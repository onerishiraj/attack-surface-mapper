package io.attacksurfacemapper.layout;

import java.awt.geom.Rectangle2D;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Renderer-independent picture of a view: positioned nodes, edges and regions in world coordinates. The canvas,
 * PNG/SVG/PDF exporters and tests all consume the same scene.
 */
public final class Scene {
    public enum NodeKind { ORIGIN, FOLDER, ENDPOINT, GROUP, STEP, NOTE }

    public enum EdgeStyle { TREE, SOLID, DASHED, DOTTED }

    public static final class Node {
        /** Scene-unique id; for endpoints shown once it equals the endpoint id. See {@link #refId}. */
        public String id;
        public final NodeKind kind;
        public String refId;
        public String label;
        public String sublabel;
        public String method;
        public Integer status;
        /** Fill override as 0xRRGGBB (heatmaps); -1 = default. */
        public int fill = -1;
        /** Optional short badge text drawn on the node, e.g. a count or coverage. */
        public String badge;
        public boolean dashedOutline;
        public boolean collapsed;
        public boolean expandable;
        public int hiddenChildren;
        public boolean pinned;
        public boolean bookmarked;
        public boolean flagged;
        public String tooltip;
        public double x;
        public double y;
        public double w;
        public double h;
        public int depth;
        public int order;

        public Node(String id, NodeKind kind, String label) {
            this.id = id;
            this.kind = kind;
            this.label = label;
        }

        public Rectangle2D bounds() {
            return new Rectangle2D.Double(x - w / 2, y - h / 2, w, h);
        }

        public boolean contains(double px, double py) {
            return Math.abs(px - x) <= w / 2 && Math.abs(py - y) <= h / 2;
        }
    }

    public static final class Edge {
        public final String from;
        public final String to;
        /** Relationship type name (EdgeType) or "TREE" for hierarchy lines. */
        public final String type;
        public final EdgeStyle style;
        public final boolean directed;
        public String label;
        public String refId;
        public int weight = 1;
        public int color = -1;

        public Edge(String from, String to, String type, EdgeStyle style, boolean directed) {
            this.from = from;
            this.to = to;
            this.type = type;
            this.style = style;
            this.directed = directed;
        }
    }

    /** Labelled rectangle drawn behind nodes (function clusters, swimlanes). */
    public static final class Region {
        public final String id;
        public String label;
        public int color;
        public boolean dashed;
        public double x, y, w, h;
        public String refId;

        public Region(String id, String label, int color) {
            this.id = id;
            this.label = label;
            this.color = color;
        }

        public Rectangle2D bounds() {
            return new Rectangle2D.Double(x, y, w, h);
        }
    }

    public final List<Node> nodes = new ArrayList<>();
    public final List<Edge> edges = new ArrayList<>();
    public final List<Region> regions = new ArrayList<>();
    /** Text shown when the scene is empty (explains why, e.g. filters or no recordings). */
    public String emptyMessage;
    /** Number of underlying items not shown because of aggregation or limits. */
    public int aggregated;
    private Map<String, Node> index;

    public Node node(String id) {
        if (index == null || index.size() != nodes.size()) {
            Map<String, Node> m = new HashMap<>(nodes.size() * 2);
            for (Node n : nodes) m.put(n.id, n);
            index = m;
        }
        return index.get(id);
    }

    public Node add(Node n) {
        nodes.add(n);
        index = null;
        return n;
    }

    public Rectangle2D bounds() {
        if (nodes.isEmpty() && regions.isEmpty()) return new Rectangle2D.Double(0, 0, 100, 100);
        double minX = Double.MAX_VALUE, minY = Double.MAX_VALUE, maxX = -Double.MAX_VALUE, maxY = -Double.MAX_VALUE;
        for (Node n : nodes) {
            minX = Math.min(minX, n.x - n.w / 2);
            minY = Math.min(minY, n.y - n.h / 2);
            maxX = Math.max(maxX, n.x + n.w / 2);
            maxY = Math.max(maxY, n.y + n.h / 2);
        }
        for (Region r : regions) {
            minX = Math.min(minX, r.x);
            minY = Math.min(minY, r.y);
            maxX = Math.max(maxX, r.x + r.w);
            maxY = Math.max(maxY, r.y + r.h);
        }
        return new Rectangle2D.Double(minX, minY, maxX - minX, maxY - minY);
    }

    /** Signature of the structure (ids and edges), used to skip re-layout when nothing structural changed. */
    public long structureHash() {
        long h = 1125899906842597L;
        for (Node n : nodes) h = 31 * h + n.id.hashCode() + (n.collapsed ? 7 : 0);
        for (Edge e : edges) h = 31 * h + e.from.hashCode() * 17 + e.to.hashCode() + e.type.hashCode();
        return h;
    }

    public List<Node> nodesView() {
        return Collections.unmodifiableList(nodes);
    }
}
