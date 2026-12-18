package io.attacksurfacemapper.ui.graph;

import io.attacksurfacemapper.layout.Scene;
import io.attacksurfacemapper.layout.SpatialIndex;
import io.attacksurfacemapper.ui.Theme;

import javax.accessibility.AccessibleContext;
import javax.swing.JComponent;
import javax.swing.KeyStroke;
import javax.swing.Timer;
import javax.swing.ToolTipManager;
import java.awt.AlphaComposite;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Composite;
import java.awt.Cursor;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Point;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.awt.Shape;
import java.awt.Stroke;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.event.MouseWheelEvent;
import java.awt.font.FontRenderContext;
import java.awt.geom.AffineTransform;
import java.awt.geom.CubicCurve2D;
import java.awt.geom.Line2D;
import java.awt.geom.Path2D;
import java.awt.geom.Point2D;
import java.awt.geom.QuadCurve2D;
import java.awt.geom.Rectangle2D;
import java.awt.geom.RoundRectangle2D;
import java.awt.image.BufferedImage;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Java2D canvas for every graph view. World → screen transform with zoom at the cursor, panning, lasso, node
 * dragging (pins), keyboard navigation, level-of-detail rendering, culling via {@link SpatialIndex}, minimap and
 * legend overlays, and animated transitions between layouts. Each canvas owns its viewport, so pop-out windows
 * never move each other.
 */
public final class GraphCanvas extends JComponent {
    public enum TreeMode { NONE, HORIZONTAL, RADIAL }

    public interface Listener {
        default void nodeClicked(Scene.Node n, boolean toggle) {}
        default void backgroundClicked() {}
        default void nodeActivated(Scene.Node n) {}
        default void lassoSelected(List<Scene.Node> nodes, boolean add) {}
        default void nodeMoved(Scene.Node n, double oldX, double oldY, boolean wasPinned) {}
        default void edgeClicked(Scene.Edge e) {}
        default void contextMenu(Scene.Node n, Point screen) {}
    }

    public static final double MIN_SCALE = 0.02;
    public static final double MAX_SCALE = 4.0;
    private static final double LABEL_SCALE = 0.3;
    private static final double DOT_SCALE = 0.16;
    private static final int MINIMAP_W = 200;
    private static final int MINIMAP_H = 130;

    private Theme theme;
    private Scene scene = new Scene();
    private SpatialIndex index = new SpatialIndex(scene, 240);
    private TreeMode treeMode = TreeMode.HORIZONTAL;
    private Listener listener = new Listener() {};
    private double scale = 1;
    private double tx = 40;
    private double ty = 40;
    private boolean fitted;
    private Set<String> highlighted = Set.of();
    private String primary;
    private String selectedEdge;
    private Scene.Node hover;
    private boolean showMinimap = true;
    private boolean showLegend;
    private BufferedImage minimapCache;
    private Map<String, double[]> animFrom = Map.of();
    private long animStart;
    private final Timer animTimer;
    private Rectangle2D lasso;
    private String status = "";
    private Font font;
    private Font bold;
    private Font small;

    public GraphCanvas(Theme theme) {
        setTheme(theme);
        setFocusable(true);
        setOpaque(true);
        ToolTipManager.sharedInstance().registerComponent(this);
        animTimer = new Timer(15, e -> {
            if (System.currentTimeMillis() - animStart > 240) {
                animFrom = Map.of();
                ((Timer) e.getSource()).stop();
            }
            repaint();
        });
        Mouse m = new Mouse();
        addMouseListener(m);
        addMouseMotionListener(m);
        addMouseWheelListener(m);
        keys();
        getAccessibleContext().setAccessibleName("Application map");
    }

    @Override
    public AccessibleContext getAccessibleContext() {
        if (accessibleContext == null) {
            accessibleContext = new AccessibleJComponent() {
                @Override
                public javax.accessibility.AccessibleRole getAccessibleRole() {
                    return javax.accessibility.AccessibleRole.CANVAS;
                }
            };
        }
        return accessibleContext;
    }

    public void setTheme(Theme t) {
        theme = t;
        font = t.font.deriveFont(12f);
        bold = font.deriveFont(Font.BOLD);
        small = font.deriveFont(10.5f);
        minimapCache = null;
        repaint();
    }

    public void setListener(Listener l) { listener = l; }
    public Scene scene() { return scene; }
    public double scale() { return scale; }
    public Point2D.Double translation() { return new Point2D.Double(tx, ty); }
    public void setTreeMode(TreeMode m) { treeMode = m; repaint(); }
    public void setShowMinimap(boolean b) { showMinimap = b; repaint(); }
    public boolean showMinimap() { return showMinimap; }
    public void setShowLegend(boolean b) { showLegend = b; repaint(); }
    public boolean showLegend() { return showLegend; }
    public void setStatus(String s) { status = s == null ? "" : s; repaint(); }

    /** Text width measurement usable off the EDT for layout. */
    public io.attacksurfacemapper.graph.Projections.TextMeasure measure() {
        Font f = font;
        Font b = bold;
        FontRenderContext frc = new FontRenderContext(null, true, true);
        return s -> s == null ? 0 : Math.max(f.getStringBounds(s, frc).getWidth(), 0) + (s.length() <= 7 ? b.getStringBounds(s, frc).getWidth() - f.getStringBounds(s, frc).getWidth() : 0);
    }

    /** Replaces the scene, animating nodes that exist in both from their old position. */
    public void setScene(Scene next, boolean animate) {
        Map<String, double[]> from = new HashMap<>();
        if (animate && !scene.nodes.isEmpty() && next.nodes.size() < 4000) {
            for (Scene.Node n : scene.nodes) from.put(n.id, new double[]{n.x, n.y});
        }
        scene = next;
        index = new SpatialIndex(next, 240);
        minimapCache = null;
        if (!from.isEmpty()) {
            animFrom = from;
            animStart = System.currentTimeMillis();
            animTimer.restart();
        } else animFrom = Map.of();
        if (!fitted && !next.nodes.isEmpty()) {
            fitted = true;
            if (getWidth() > 0) fit();
        }
        getAccessibleContext().setAccessibleDescription(next.nodes.size() + " nodes, " + next.edges.size() + " connections");
        repaint();
    }

    public void setHighlighted(Set<String> refIds, String primaryRef) {
        highlighted = refIds == null ? Set.of() : refIds;
        primary = primaryRef;
        repaint();
    }

    public void setSelectedEdge(String edgeRef) {
        selectedEdge = edgeRef;
        repaint();
    }

    // ------------------------------------------------------------------ viewport

    public void fit() {
        Rectangle2D b = scene.bounds();
        int w = Math.max(1, getWidth()), h = Math.max(1, getHeight());
        if (b.isEmpty()) return;
        double s = Math.min((w - 80) / b.getWidth(), (h - 80) / b.getHeight());
        scale = clamp(Math.min(s, 1.25));
        tx = w / 2.0 - b.getCenterX() * scale;
        ty = h / 2.0 - b.getCenterY() * scale;
        repaint();
    }

    public void zoomAt(double factor, double sx, double sy) {
        double ns = clamp(scale * factor);
        double wx = (sx - tx) / scale, wy = (sy - ty) / scale;
        scale = ns;
        tx = sx - wx * scale;
        ty = sy - wy * scale;
        repaint();
    }

    public void zoom(double factor) {
        zoomAt(factor, getWidth() / 2.0, getHeight() / 2.0);
    }

    public void resetZoom() {
        zoom(1 / scale);
    }

    public void panBy(double dx, double dy) {
        tx += dx;
        ty += dy;
        repaint();
    }

    public void centerOn(double wx, double wy) {
        tx = getWidth() / 2.0 - wx * scale;
        ty = getHeight() / 2.0 - wy * scale;
        repaint();
    }

    /** Brings a node into view without changing zoom unless it is unreadably small. */
    public boolean reveal(String refId) {
        Scene.Node n = byRef(refId);
        if (n == null) return false;
        if (scale < LABEL_SCALE) scale = 0.9;
        Point2D p = toScreen(n.x, n.y);
        if (p.getX() < 40 || p.getY() < 40 || p.getX() > getWidth() - 40 || p.getY() > getHeight() - 40) centerOn(n.x, n.y);
        repaint();
        return true;
    }

    public Scene.Node byRef(String refId) {
        if (refId == null) return null;
        Scene.Node n = scene.node(refId);
        if (n != null) return n;
        for (Scene.Node x : scene.nodes) if (refId.equals(x.refId)) return x;
        return null;
    }

    private static double clamp(double s) {
        return Math.max(MIN_SCALE, Math.min(MAX_SCALE, s));
    }

    public Point2D toScreen(double wx, double wy) {
        return new Point2D.Double(wx * scale + tx, wy * scale + ty);
    }

    public Point2D toWorld(double sx, double sy) {
        return new Point2D.Double((sx - tx) / scale, (sy - ty) / scale);
    }

    public Rectangle2D visibleWorld() {
        Point2D a = toWorld(0, 0), b = toWorld(getWidth(), getHeight());
        return new Rectangle2D.Double(a.getX(), a.getY(), b.getX() - a.getX(), b.getY() - a.getY());
    }

    /** Hit test in screen coordinates (used by tests and mouse handling). */
    public Scene.Node nodeAt(double sx, double sy) {
        Point2D w = toWorld(sx, sy);
        Scene.Node n = index.hit(w.getX(), w.getY());
        if (n != null || scale >= LABEL_SCALE) return n;
        // small zoom: accept clicks within 4 px of a node
        double tol = 4 / scale;
        for (Scene.Node c : index.query(new Rectangle2D.Double(w.getX() - tol, w.getY() - tol, 2 * tol, 2 * tol))) return c;
        return null;
    }

    private double[] pos(Scene.Node n) {
        if (animFrom.isEmpty()) return new double[]{n.x, n.y};
        double[] f = animFrom.get(n.id);
        if (f == null) return new double[]{n.x, n.y};
        double t = Math.min(1, (System.currentTimeMillis() - animStart) / 240.0);
        t = 1 - Math.pow(1 - t, 3);
        return new double[]{f[0] + (n.x - f[0]) * t, f[1] + (n.y - f[1]) * t};
    }

    // ------------------------------------------------------------------ painting

    @Override
    protected void paintComponent(Graphics g0) {
        Graphics2D g = (Graphics2D) g0.create();
        try {
            paintScene(g, getWidth(), getHeight(), true);
        } finally {
            g.dispose();
        }
    }

    /** Paints the whole picture; overlays (minimap, legend, status) only when {@code chrome} is true. */
    public void paintScene(Graphics2D g, int w, int h, boolean chrome) {
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
        g.setColor(theme.canvas);
        g.fillRect(0, 0, w, h);
        if (scene.nodes.isEmpty() && scene.regions.isEmpty()) {
            g.setFont(font.deriveFont(14f));
            g.setColor(theme.muted);
            String msg = scene.emptyMessage == null ? "Nothing to show" : scene.emptyMessage;
            FontMetrics fm = g.getFontMetrics();
            g.drawString(msg, (w - fm.stringWidth(msg)) / 2, h / 2);
            return;
        }
        Rectangle2D view = visibleWorld();
        Rectangle2D margin = new Rectangle2D.Double(view.getX() - 300 / scale, view.getY() - 300 / scale, view.getWidth() + 600 / scale,
                view.getHeight() + 600 / scale);
        AffineTransform saved = g.getTransform();
        g.translate(tx, ty);
        g.scale(scale, scale);
        paintRegions(g, view);
        List<Scene.Node> visible = index.query(margin);
        Set<String> visibleIds = new HashSet<>(visible.size() * 2);
        for (Scene.Node n : visible) visibleIds.add(n.id);
        paintEdges(g, visibleIds);
        visible.sort(Comparator.comparingInt(n -> n.order));
        for (Scene.Node n : visible) paintNode(g, n);
        if (lasso != null) {
            g.setColor(PaintCache.alpha(theme.select, 40));
            g.fill(lasso);
            g.setColor(theme.select);
            g.setStroke(PaintCache.plain((float) (1 / scale)));
            g.draw(lasso);
        }
        g.setTransform(saved);
        if (!chrome) return;
        if (showMinimap && scene.nodes.size() > 1) paintMinimap(g, w, h);
        if (showLegend) paintLegend(g);
        String info = status + (scene.aggregated > 0 ? "   ·   " + scene.aggregated + " more not shown (limit or collapsed)" : "");
        if (!info.isBlank()) {
            g.setFont(small);
            g.setColor(theme.muted);
            g.drawString(info, 10, h - 10);
        }
    }

    private void paintRegions(Graphics2D g, Rectangle2D view) {
        for (Scene.Region r : scene.regions) {
            if (!r.bounds().intersects(view)) continue;
            Color c = PaintCache.opaque(r.color);
            RoundRectangle2D rr = new RoundRectangle2D.Double(r.x, r.y, r.w, r.h, 14, 14);
            g.setColor(PaintCache.alpha(c, theme.mode == Theme.Mode.LIGHT ? 26 : 34));
            g.fill(rr);
            g.setColor(PaintCache.alpha(c, 170));
            g.setStroke(r.dashed ? dashed(1.4f) : PaintCache.plain(1.4f));
            g.draw(rr);
            if (scale > 0.12) {
                g.setFont(bold.deriveFont(scale < 0.4 ? (float) (13 / Math.max(scale, 0.2)) : 13f));
                g.setColor(theme.ink);
                g.drawString(r.label, (float) (r.x + 14), (float) (r.y + 21));
            }
        }
    }

    private void paintEdges(Graphics2D g, Set<String> visibleIds) {
        boolean anySelection = !highlighted.isEmpty();
        paintNo++;
        batchOrder.clear();
        List<Scene.Edge> emphasised = new ArrayList<>();
        for (Scene.Edge e : scene.edges) {
            if (!visibleIds.contains(e.from) && !visibleIds.contains(e.to)) continue;
            Scene.Node a = scene.node(e.from), b = scene.node(e.to);
            if (a == null || b == null) continue;
            boolean touches = anySelection && (isHighlighted(a) || isHighlighted(b));
            boolean selected = e.refId != null && e.refId.equals(selectedEdge);
            if (touches || selected) {
                emphasised.add(e);
                continue;
            }
            batch(e.type, e.style).path.append(edgeShape(e, a, b), false);
        }
        Composite c0 = g.getComposite();
        if (anySelection) g.setComposite(AlphaComposite.getInstance(AlphaComposite.SRC_OVER, 0.45f));
        for (Batch bt : batchOrder) {
            g.setColor(theme.edgeType(bt.type));
            g.setStroke(stroke(bt.style, "TREE".equals(bt.type) ? 1.1f : 1.5f));
            g.draw(bt.path);
        }
        g.setComposite(c0);
        for (Scene.Edge e : scene.edges) {
            if (!e.directed || "TREE".equals(e.type) || emphasised.contains(e)) continue;
            if (!visibleIds.contains(e.to) || scale < DOT_SCALE) continue;
            Scene.Node a = scene.node(e.from), b = scene.node(e.to);
            if (a == null || b == null) continue;
            g.setColor(PaintCache.alpha(theme.edgeType(e.type), anySelection ? 110 : 230));
            arrow(g, e, a, b);
        }
        for (Scene.Edge e : emphasised) {
            Scene.Node a = scene.node(e.from), b = scene.node(e.to);
            boolean sel = e.refId != null && e.refId.equals(selectedEdge);
            g.setColor(sel ? theme.select : theme.edgeType(e.type));
            g.setStroke(stroke(e.style, sel ? 3f : 2.2f));
            g.draw(edgeShape(e, a, b));
            if (e.directed && !"TREE".equals(e.type)) arrow(g, e, a, b);
            if (scale > 0.7 && e.label != null && !"TREE".equals(e.type)) {
                double[] pa = pos(a), pb = pos(b);
                g.setFont(small);
                g.setColor(theme.muted);
                g.drawString(e.label + (e.weight > 1 ? " ×" + e.weight : ""), (float) ((pa[0] + pb[0]) / 2 + 4), (float) ((pa[1] + pb[1]) / 2 - 4));
            }
        }
    }

    private Stroke stroke(Scene.EdgeStyle style, float w) {
        // keep lines readable when zoomed out: world width grows as scale drops (capped)
        float sw = (float) (w / Math.min(1, Math.max(scale, 0.3)));
        return PaintCache.edge(style, sw, w);
    }

    private static Stroke dashed(float w) {
        return PaintCache.dashed(w);
    }

    /** Reused edge batches: one path per (edge type, style), reset every paint instead of reallocated. */
    private static final class Batch {
        final String type;
        final Scene.EdgeStyle style;
        final Path2D.Double path = new Path2D.Double();
        int paint = -1;

        Batch(String type, Scene.EdgeStyle style) {
            this.type = type;
            this.style = style;
        }
    }

    private final Map<String, java.util.EnumMap<Scene.EdgeStyle, Batch>> batchIndex = new java.util.HashMap<>();
    private final List<Batch> batchOrder = new ArrayList<>();
    private int paintNo;

    /** The batch for this edge kind in the current paint; first use in a paint appends it to the draw order. */
    private Batch batch(String type, Scene.EdgeStyle style) {
        Batch b = batchIndex.computeIfAbsent(type, k -> new java.util.EnumMap<>(Scene.EdgeStyle.class))
                .computeIfAbsent(style, k -> new Batch(type, style));
        if (b.paint != paintNo) {
            b.paint = paintNo;
            b.path.reset();
            batchOrder.add(b);
        }
        return b;
    }

    Shape edgeShape(Scene.Edge e, Scene.Node a, Scene.Node b) {
        double[] pa = pos(a), pb = pos(b);
        if ("TREE".equals(e.type)) {
            if (treeMode == TreeMode.HORIZONTAL) {
                double x1 = pa[0] + a.w / 2, x2 = pb[0] - b.w / 2, mx = (x1 + x2) / 2;
                return new CubicCurve2D.Double(x1, pa[1], mx, pa[1], mx, pb[1], x2, pb[1]);
            }
            return new Line2D.Double(pa[0], pa[1], pb[0], pb[1]);
        }
        double[] q = control(pa, pb);
        double[] end = boundary(b, pb, q);
        double[] start = boundary(a, pa, q);
        return new QuadCurve2D.Double(start[0], start[1], q[0], q[1], end[0], end[1]);
    }

    private static double[] control(double[] pa, double[] pb) {
        double dx = pb[0] - pa[0], dy = pb[1] - pa[1];
        double len = Math.hypot(dx, dy);
        double bulge = Math.min(120, len * 0.18);
        return new double[]{(pa[0] + pb[0]) / 2 - dy / Math.max(len, 1) * bulge, (pa[1] + pb[1]) / 2 + dx / Math.max(len, 1) * bulge};
    }

    /** Point where the segment from the node centre towards (tx,ty) leaves the node rectangle. */
    private static double[] boundary(Scene.Node n, double[] c, double[] toward) {
        double dx = toward[0] - c[0], dy = toward[1] - c[1];
        if (dx == 0 && dy == 0) return c;
        double sx = dx == 0 ? Double.MAX_VALUE : (n.w / 2) / Math.abs(dx);
        double sy = dy == 0 ? Double.MAX_VALUE : (n.h / 2) / Math.abs(dy);
        double s = Math.min(sx, sy);
        return new double[]{c[0] + dx * s, c[1] + dy * s};
    }

    private final Path2D.Double arrowPath = new Path2D.Double();

    private void arrow(Graphics2D g, Scene.Edge e, Scene.Node a, Scene.Node b) {
        double[] pa = pos(a), pb = pos(b);
        double[] q = control(pa, pb);
        double[] tip = boundary(b, pb, q);
        double ang = Math.atan2(tip[1] - q[1], tip[0] - q[0]);
        double len = 9 / Math.min(1, Math.max(scale, 0.3));
        Path2D.Double p = arrowPath; // filled immediately, so one scratch path is reused per canvas
        p.reset();
        p.moveTo(tip[0], tip[1]);
        p.lineTo(tip[0] - len * Math.cos(ang - 0.4), tip[1] - len * Math.sin(ang - 0.4));
        p.lineTo(tip[0] - len * Math.cos(ang + 0.4), tip[1] - len * Math.sin(ang + 0.4));
        p.closePath();
        g.fill(p);
    }

    private boolean isHighlighted(Scene.Node n) {
        return highlighted.contains(n.id) || n.refId != null && highlighted.contains(n.refId);
    }

    private void paintNode(Graphics2D g, Scene.Node n) {
        double[] p = pos(n);
        double x = p[0] - n.w / 2, y = p[1] - n.h / 2;
        boolean sel = isHighlighted(n);
        boolean prim = primary != null && (primary.equals(n.id) || primary.equals(n.refId));
        Color methodColor = n.method == null ? theme.muted : theme.method(n.method);
        if (scale < DOT_SCALE) {
            g.setColor(sel ? theme.select : n.fill >= 0 ? PaintCache.opaque(n.fill) : n.kind == Scene.NodeKind.ENDPOINT ? methodColor : theme.muted);
            double r = Math.max(4 / scale, Math.min(n.w, n.h) * 0.6);
            g.fill(new Rectangle2D.Double(p[0] - r / 2, p[1] - r / 2, r, r));
            return;
        }
        RoundRectangle2D box = new RoundRectangle2D.Double(x, y, n.w, n.h, 8, 8);
        Color fill = n.fill >= 0 ? PaintCache.opaque(n.fill) : switch (n.kind) {
            case ORIGIN -> theme.raised;
            case FOLDER -> theme.panel;
            default -> theme.raised;
        };
        g.setColor(fill);
        g.fill(box);
        if (n.kind == Scene.NodeKind.ENDPOINT && n.fill < 0) {
            g.setColor(methodColor);
            g.fill(new RoundRectangle2D.Double(x, y, 4, n.h, 4, 4));
        }
        if (n.kind == Scene.NodeKind.ORIGIN) {
            g.setColor(theme.accent);
            g.fill(new RoundRectangle2D.Double(x, y, 4, n.h, 4, 4));
        }
        float ow = sel ? 2.2f : 1f;
        g.setStroke(n.dashedOutline ? dashed(ow) : PaintCache.plain(ow));
        g.setColor(sel ? theme.select : n == hover ? theme.ink : theme.line);
        g.draw(box);
        if (prim) {
            g.setStroke(PaintCache.plain(1f));
            g.setColor(PaintCache.alpha(theme.select, 120));
            g.draw(new RoundRectangle2D.Double(x - 3, y - 3, n.w + 6, n.h + 6, 11, 11));
        }
        if (n.flagged) {
            g.setColor(Theme.hex(0xE5534B));
            g.fill(new java.awt.geom.Ellipse2D.Double(x + n.w - 5, y - 4, 9, 9));
        }
        if (scale < LABEL_SCALE) return;
        Color text = n.fill >= 0 ? theme.textOn(fill) : theme.ink;
        double cy = p[1] + 4.5;
        double cx = x + 10;
        if (n.kind == Scene.NodeKind.ENDPOINT) {
            g.setFont(bold);
            g.setColor(n.fill >= 0 ? text : methodColor);
            g.drawString(n.method, (float) cx, (float) cy);
            cx += g.getFontMetrics().stringWidth(n.method) + 7;
        } else if (n.expandable) {
            g.setFont(bold);
            g.setColor(theme.muted);
            String glyph = n.collapsed ? "▸" : "▾";
            g.drawString(glyph, (float) cx - 3, (float) cy);
            cx += g.getFontMetrics().stringWidth(glyph) + 3;
        }
        g.setFont(n.kind == Scene.NodeKind.ORIGIN ? bold : font);
        g.setColor(text);
        String label = (n.bookmarked ? "★ " : "") + n.label;
        double right = x + n.w - 8;
        String tail = null;
        if (n.kind == Scene.NodeKind.ENDPOINT) tail = n.badge != null ? n.badge : n.status == null ? null : String.valueOf(n.status);
        else if (n.badge != null) tail = n.badge;
        FontMetrics fm = g.getFontMetrics();
        int tailW = tail == null ? 0 : g.getFontMetrics(small).stringWidth(tail) + 12;
        g.drawString(elide(label, fm, (int) (right - tailW - cx)), (float) cx, (float) cy);
        if (tail != null) {
            g.setFont(small);
            int tw = g.getFontMetrics().stringWidth(tail);
            if (n.kind == Scene.NodeKind.ENDPOINT && n.badge == null) {
                g.setColor(n.fill >= 0 ? text : theme.status(n.status));
                g.drawString(tail, (float) (right - tw), (float) cy);
            } else {
                RoundRectangle2D pill = new RoundRectangle2D.Double(right - tw - 8, p[1] - 8, tw + 10, 16, 16, 16);
                g.setColor(PaintCache.alpha(theme.ink, 30));
                g.fill(pill);
                g.setColor(text);
                g.drawString(tail, (float) (right - tw - 3), (float) (p[1] + 4));
            }
        }
    }

    static String elide(String s, FontMetrics fm, int max) {
        if (max <= 10) return "";
        if (fm.stringWidth(s) <= max) return s;
        int lo = 0, hi = s.length();
        while (lo < hi) {
            int mid = (lo + hi + 1) / 2;
            if (fm.stringWidth(s.substring(0, mid) + "…") <= max) lo = mid;
            else hi = mid - 1;
        }
        return s.substring(0, lo) + "…";
    }

    private Rectangle minimapRect(int w, int h) {
        return new Rectangle(w - MINIMAP_W - 12, h - MINIMAP_H - 12, MINIMAP_W, MINIMAP_H);
    }

    private void paintMinimap(Graphics2D g, int w, int h) {
        Rectangle r = minimapRect(w, h);
        Rectangle2D b = scene.bounds();
        double s = Math.min((r.width - 10) / b.getWidth(), (r.height - 10) / b.getHeight());
        if (minimapCache == null) {
            BufferedImage img = new BufferedImage(r.width, r.height, BufferedImage.TYPE_INT_ARGB);
            Graphics2D mg = img.createGraphics();
            mg.setColor(PaintCache.alpha(theme.panel, 235));
            mg.fillRoundRect(0, 0, r.width, r.height, 8, 8);
            for (Scene.Region reg : scene.regions) {
                mg.setColor(PaintCache.alpha(PaintCache.opaque(reg.color), 90));
                mg.fill(new Rectangle2D.Double(5 + (reg.x - b.getX()) * s, 5 + (reg.y - b.getY()) * s, reg.w * s, reg.h * s));
            }
            for (Scene.Node n : scene.nodes) {
                mg.setColor(n.method == null ? theme.muted : theme.method(n.method));
                mg.fill(new Rectangle2D.Double(5 + (n.x - b.getX()) * s - 1, 5 + (n.y - b.getY()) * s - 1, Math.max(2, n.w * s), 2));
            }
            mg.dispose();
            minimapCache = img;
        }
        g.drawImage(minimapCache, r.x, r.y, null);
        g.setColor(theme.line);
        g.drawRoundRect(r.x, r.y, r.width, r.height, 8, 8);
        Rectangle2D v = visibleWorld();
        Rectangle2D vr = new Rectangle2D.Double(r.x + 5 + (v.getX() - b.getX()) * s, r.y + 5 + (v.getY() - b.getY()) * s,
                v.getWidth() * s, v.getHeight() * s).createIntersection(r);
        g.setColor(PaintCache.alpha(theme.select, 50));
        g.fill(vr);
        g.setColor(theme.select);
        g.draw(vr);
    }

    private boolean minimapNavigate(Point p) {
        if (!showMinimap || scene.nodes.size() <= 1) return false;
        Rectangle r = minimapRect(getWidth(), getHeight());
        if (!r.contains(p)) return false;
        Rectangle2D b = scene.bounds();
        double s = Math.min((r.width - 10) / b.getWidth(), (r.height - 10) / b.getHeight());
        centerOn(b.getX() + (p.x - r.x - 5) / s, b.getY() + (p.y - r.y - 5) / s);
        return true;
    }

    private void paintLegend(Graphics2D g) {
        Set<String> types = new java.util.TreeSet<>();
        Set<String> styles = new java.util.TreeSet<>();
        for (Scene.Edge e : scene.edges) {
            types.add(e.type);
            styles.add(e.style.name());
        }
        List<String[]> rows = new ArrayList<>();
        for (String m : List.of("GET", "POST", "PUT", "PATCH", "DELETE")) rows.add(new String[]{"method", m});
        for (String t : types) rows.add(new String[]{"edge", t});
        rows.add(new String[]{"note", "Dashed outline: referenced only (never observed)"});
        if (styles.contains("DASHED")) rows.add(new String[]{"note", "Dashed line: heuristic or low-confidence relation"});
        rows.add(new String[]{"note", "Red dot: open finding · ★ bookmarked"});
        int lh = 18, w = 330, h = rows.size() * lh + 16;
        g.setColor(PaintCache.alpha(theme.panel, 240));
        g.fillRoundRect(10, 10, w, h, 8, 8);
        g.setColor(theme.line);
        g.drawRoundRect(10, 10, w, h, 8, 8);
        g.setFont(small);
        int y = 10 + 8 + 12;
        for (String[] r : rows) {
            switch (r[0]) {
                case "method" -> {
                    g.setColor(theme.method(r[1]));
                    g.fillRect(20, y - 9, 10, 10);
                    g.setColor(theme.ink);
                    g.drawString(r[1], 38, y);
                }
                case "edge" -> {
                    g.setColor(theme.edgeType(r[1]));
                    boolean heur = r[1].equals("REFERER") || r[1].equals("TEMPORAL");
                    g.setStroke(heur ? dashed(2f) : PaintCache.plain(2f));
                    g.drawLine(18, y - 4, 32, y - 4);
                    g.setColor(theme.ink);
                    g.drawString(edgeLabel(r[1]), 38, y);
                }
                default -> {
                    g.setColor(theme.muted);
                    g.drawString(r[1], 20, y);
                }
            }
            y += lh;
        }
    }

    private static String edgeLabel(String type) {
        if ("TREE".equals(type)) return "Path hierarchy";
        try {
            return io.attacksurfacemapper.model.EdgeType.valueOf(type).label();
        } catch (IllegalArgumentException e) {
            return type;
        }
    }

    @Override
    public String getToolTipText(MouseEvent e) {
        Scene.Node n = nodeAt(e.getX(), e.getY());
        return n == null ? null : n.tooltip;
    }

    // ------------------------------------------------------------------ input

    private void keys() {
        bind("LEFT", () -> panBy(60, 0));
        bind("RIGHT", () -> panBy(-60, 0));
        bind("UP", () -> panBy(0, 60));
        bind("DOWN", () -> panBy(0, -60));
        bind("EQUALS", () -> zoom(1.2));
        bind("shift EQUALS", () -> zoom(1.2));
        bind("ADD", () -> zoom(1.2));
        bind("MINUS", () -> zoom(1 / 1.2));
        bind("SUBTRACT", () -> zoom(1 / 1.2));
        bind("0", this::resetZoom);
        bind("F", this::fit);
        bind("M", () -> setShowMinimap(!showMinimap));
        bind("L", () -> setShowLegend(!showLegend));
        bind("TAB", () -> step(1));
        bind("shift TAB", () -> step(-1));
        bind("ENTER", () -> {
            Scene.Node n = byRef(primary);
            if (n != null) listener.nodeActivated(n);
        });
        bind("ESCAPE", listener::backgroundClicked);
        bind("CONTEXT_MENU", () -> {
            Scene.Node n = byRef(primary);
            if (n != null) {
                Point2D p = toScreen(n.x, n.y);
                listener.contextMenu(n, new Point((int) p.getX(), (int) p.getY()));
            }
        });
        setFocusTraversalKeysEnabled(false);
    }

    private void bind(String key, Runnable r) {
        getInputMap(WHEN_FOCUSED).put(KeyStroke.getKeyStroke(key), key);
        getActionMap().put(key, io.attacksurfacemapper.ui.Ui.action(key, null, e -> {
            if (key.equals("ESCAPE")) listener.backgroundClicked();
            else r.run();
        }));
    }

    /** Keyboard navigation through nodes in layout order. */
    private void step(int dir) {
        if (scene.nodes.isEmpty()) return;
        List<Scene.Node> ordered = new ArrayList<>(scene.nodes);
        ordered.sort(Comparator.comparingInt(n -> n.order));
        int idx = -1;
        Scene.Node cur = byRef(primary);
        if (cur != null) idx = ordered.indexOf(cur);
        Scene.Node next = ordered.get(Math.floorMod(idx + dir, ordered.size()));
        listener.nodeClicked(next, false);
        reveal(next.refId != null ? next.refId : next.id);
        getAccessibleContext().firePropertyChange(AccessibleContext.ACCESSIBLE_NAME_PROPERTY, null, next.label);
    }

    private final class Mouse extends MouseAdapter {
        private Point press;
        private Point last;
        private Scene.Node dragNode;
        private double dragOX, dragOY;
        private boolean dragging;
        private boolean lassoMode;
        private boolean minimapDrag;

        @Override
        public void mousePressed(MouseEvent e) {
            requestFocusInWindow();
            press = e.getPoint();
            last = e.getPoint();
            dragging = false;
            if (e.isPopupTrigger()) {
                popup(e);
                return;
            }
            if (minimapNavigate(e.getPoint())) {
                minimapDrag = true;
                return;
            }
            dragNode = javax.swing.SwingUtilities.isLeftMouseButton(e) ? nodeAt(e.getX(), e.getY()) : null;
            if (dragNode != null) {
                dragOX = dragNode.x;
                dragOY = dragNode.y;
            }
            lassoMode = dragNode == null && e.isShiftDown() && javax.swing.SwingUtilities.isLeftMouseButton(e);
        }

        @Override
        public void mouseDragged(MouseEvent e) {
            if (minimapDrag) {
                minimapNavigate(e.getPoint());
                return;
            }
            if (press == null) return;
            if (!dragging && press.distance(e.getPoint()) < 4) return;
            dragging = true;
            if (dragNode != null) {
                dragNode.x += (e.getX() - last.x) / scale;
                dragNode.y += (e.getY() - last.y) / scale;
                setCursor(Cursor.getPredefinedCursor(Cursor.MOVE_CURSOR));
            } else if (lassoMode) {
                Point2D a = toWorld(press.x, press.y), b = toWorld(e.getX(), e.getY());
                lasso = new Rectangle2D.Double(Math.min(a.getX(), b.getX()), Math.min(a.getY(), b.getY()), Math.abs(a.getX() - b.getX()),
                        Math.abs(a.getY() - b.getY()));
            } else {
                panBy(e.getX() - last.x, e.getY() - last.y);
                setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            }
            last = e.getPoint();
            repaint();
        }

        @Override
        public void mouseReleased(MouseEvent e) {
            setCursor(Cursor.getDefaultCursor());
            if (minimapDrag) {
                minimapDrag = false;
                return;
            }
            if (e.isPopupTrigger()) {
                popup(e);
                return;
            }
            if (dragging && dragNode != null) {
                boolean was = dragNode.pinned;
                dragNode.pinned = true;
                index = new SpatialIndex(scene, 240);
                minimapCache = null;
                listener.nodeMoved(dragNode, dragOX, dragOY, was);
            } else if (dragging && lassoMode && lasso != null) {
                List<Scene.Node> picked = index.query(lasso);
                lasso = null;
                listener.lassoSelected(picked, e.isMetaDown() || e.isControlDown());
            } else if (!dragging && javax.swing.SwingUtilities.isLeftMouseButton(e)) {
                Scene.Node n = nodeAt(e.getX(), e.getY());
                if (n != null) {
                    if (e.getClickCount() == 2) listener.nodeActivated(n);
                    else listener.nodeClicked(n, e.isShiftDown() || e.isMetaDown() || e.isControlDown());
                } else {
                    Scene.Edge edge = edgeAt(e.getX(), e.getY());
                    if (edge != null) listener.edgeClicked(edge);
                    else listener.backgroundClicked();
                }
            }
            press = null;
            dragNode = null;
            dragging = false;
            lasso = null;
            repaint();
        }

        private void popup(MouseEvent e) {
            listener.contextMenu(nodeAt(e.getX(), e.getY()), e.getPoint());
        }

        @Override
        public void mouseMoved(MouseEvent e) {
            Scene.Node n = nodeAt(e.getX(), e.getY());
            if (n != hover) {
                hover = n;
                repaint();
            }
        }

        @Override
        public void mouseWheelMoved(MouseWheelEvent e) {
            double r = e.getPreciseWheelRotation();
            if (e.isShiftDown()) panBy(-r * 40, 0);
            else zoomAt(Math.pow(1.0015, -r * (Math.abs(r) < 1 ? 60 : 100)), e.getX(), e.getY());
        }
    }

    /** Relationship edge within 5 px of the point, if any. */
    public Scene.Edge edgeAt(double sx, double sy) {
        Point2D w = toWorld(sx, sy);
        double tol = 5 / scale;
        for (Scene.Edge e : scene.edges) {
            if ("TREE".equals(e.type)) continue;
            Scene.Node a = scene.node(e.from), b = scene.node(e.to);
            if (a == null || b == null) continue;
            Shape s = edgeShape(e, a, b);
            Rectangle2D bb = s.getBounds2D();
            if (!new Rectangle2D.Double(bb.getX() - tol, bb.getY() - tol, bb.getWidth() + 2 * tol, bb.getHeight() + 2 * tol).contains(w)) continue;
            java.awt.geom.PathIterator it = s.getPathIterator(null, 1);
            double[] c = new double[6];
            double px = 0, py = 0;
            while (!it.isDone()) {
                int t = it.currentSegment(c);
                if (t == java.awt.geom.PathIterator.SEG_LINETO && Line2D.ptSegDist(px, py, c[0], c[1], w.getX(), w.getY()) <= tol) return e;
                px = c[0];
                py = c[1];
                it.next();
            }
        }
        return null;
    }

    /** Renders the full scene (no overlays) at the given scale into an image, e.g. for PNG export. */
    public static BufferedImage renderImage(Scene s, Theme theme, TreeMode mode, double imageScale, int maxPixels) {
        GraphCanvas c = new GraphCanvas(theme);
        c.treeMode = mode;
        c.setScene(s, false);
        Rectangle2D b = s.bounds();
        double sc = imageScale;
        long px = (long) ((b.getWidth() + 80) * sc) * (long) ((b.getHeight() + 80) * sc);
        if (px > maxPixels) sc = Math.sqrt(maxPixels / ((b.getWidth() + 80) * (b.getHeight() + 80)));
        int w = (int) Math.ceil((b.getWidth() + 80) * sc), h = (int) Math.ceil((b.getHeight() + 80) * sc);
        c.setSize(w, h);
        c.scale = sc;
        c.tx = -b.getX() * sc + 40 * sc;
        c.ty = -b.getY() * sc + 40 * sc;
        BufferedImage img = new BufferedImage(Math.max(1, w), Math.max(1, h), BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        c.paintScene(g, w, h, false);
        g.dispose();
        return img;
    }
}
