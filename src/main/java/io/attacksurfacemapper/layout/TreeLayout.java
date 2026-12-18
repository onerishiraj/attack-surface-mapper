package io.attacksurfacemapper.layout;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Deterministic tidy tree (left-to-right) and its radial transform. O(n). Children keep the order given, so the
 * same model always produces the same picture and new nodes only shift their own siblings below them.
 */
public final class TreeLayout {
    public static final double H_GAP = 48;
    public static final double V_GAP = 10;
    public static final double ROOT_GAP = 36;

    /** Hierarchy over scene node ids. */
    public static final class Tree {
        public final List<String> roots = new ArrayList<>();
        public final Map<String, List<String>> children = new HashMap<>();

        public void add(String parent, String child) {
            if (parent == null) roots.add(child);
            else children.computeIfAbsent(parent, k -> new ArrayList<>()).add(child);
        }

        public List<String> childrenOf(String id) {
            return children.getOrDefault(id, List.of());
        }
    }

    private TreeLayout() {}

    public static void horizontal(Scene scene, Tree tree) {
        Map<Integer, Double> colWidth = new HashMap<>();
        for (String r : tree.roots) measure(scene, tree, r, 0, colWidth);
        Map<Integer, Double> colX = new HashMap<>();
        double x = 0;
        int maxDepth = colWidth.keySet().stream().mapToInt(i -> i).max().orElse(0);
        for (int d = 0; d <= maxDepth; d++) {
            double w = colWidth.getOrDefault(d, 0.0);
            colX.put(d, x + w / 2);
            x += w + H_GAP;
        }
        double[] cursor = {0};
        int[] order = {0};
        for (String r : tree.roots) {
            place(scene, tree, r, colX, colWidth, cursor, order);
            cursor[0] += ROOT_GAP;
        }
    }

    private static void measure(Scene s, Tree t, String id, int depth, Map<Integer, Double> colWidth) {
        Scene.Node n = s.node(id);
        if (n == null) return;
        n.depth = depth;
        colWidth.merge(depth, n.w, Math::max);
        for (String c : t.childrenOf(id)) measure(s, t, c, depth + 1, colWidth);
    }

    private static double place(Scene s, Tree t, String id, Map<Integer, Double> colX, Map<Integer, Double> colWidth, double[] cursor, int[] order) {
        Scene.Node n = s.node(id);
        if (n == null) return cursor[0];
        n.order = order[0]++;
        // left-align labels within a column: node centre = column left + half its own width
        n.x = colX.get(n.depth) - colWidth.get(n.depth) / 2 + n.w / 2;
        List<String> kids = t.childrenOf(id);
        if (kids.isEmpty()) {
            n.y = cursor[0] + n.h / 2;
            cursor[0] += n.h + V_GAP;
            return n.y;
        }
        double first = Double.NaN, last = 0;
        for (String c : kids) {
            double y = place(s, t, c, colX, colWidth, cursor, order);
            if (Double.isNaN(first)) first = y;
            last = y;
        }
        n.y = (first + last) / 2;
        return n.y;
    }

    /**
     * Radial layout: leaves spread evenly by angle, parents at the mean angle of their children. Each depth gets
     * its own ring, pushed outwards only as far as needed so that neighbouring boxes on the ring do not overlap and
     * rings clear each other's boxes.
     */
    public static void radial(Scene scene, Tree tree) {
        List<String> leaves = new ArrayList<>();
        Map<String, Integer> depth = new HashMap<>();
        int maxDepth = 0;
        for (String r : tree.roots) maxDepth = Math.max(maxDepth, collect(tree, r, 1, leaves, depth));
        int nLeaves = Math.max(1, leaves.size());
        Map<String, Double> angle = new HashMap<>();
        for (int i = 0; i < leaves.size(); i++) angle.put(leaves.get(i), 2 * Math.PI * (i + 0.5) / nLeaves);
        for (String r : tree.roots) angleOf(tree, r, angle);
        boolean single = tree.roots.size() == 1;
        Map<Integer, List<Scene.Node>> byDepth = new java.util.TreeMap<>();
        int[] order = {0};
        for (String r : tree.roots) assign(scene, tree, r, depth, angle, single, byDepth, order);
        double prevRadius = 0, prevHalfW = 0;
        for (var en : byDepth.entrySet()) {
            List<Scene.Node> ring = en.getValue();
            double halfW = 0;
            for (Scene.Node n : ring) halfW = Math.max(halfW, n.w / 2);
            double r = en.getKey() == 0 ? 0 : prevRadius + Math.max(70, (prevHalfW + halfW) * 0.7 + 24);
            if (en.getKey() > 0) r = Math.max(r, ringWithoutOverlap(ring, angle, r));
            for (Scene.Node n : ring) {
                double a = angle.get(n.id);
                n.x = r * Math.cos(a);
                n.y = r * Math.sin(a);
            }
            prevRadius = r;
            prevHalfW = halfW;
        }
    }

    private static void assign(Scene s, Tree t, String id, Map<String, Integer> depth, Map<String, Double> angle, boolean single,
                               Map<Integer, List<Scene.Node>> byDepth, int[] order) {
        Scene.Node n = s.node(id);
        if (n == null) return;
        n.depth = depth.get(id) - (single ? 1 : 0);
        n.order = order[0]++;
        byDepth.computeIfAbsent(n.depth, k -> new ArrayList<>()).add(n);
        for (String c : t.childrenOf(id)) assign(s, t, c, depth, angle, single, byDepth, order);
    }

    /** Smallest radius ≥ start at which angularly adjacent boxes on this ring do not overlap. */
    private static double ringWithoutOverlap(List<Scene.Node> ring, Map<String, Double> angle, double start) {
        if (ring.size() < 2) return start;
        List<Scene.Node> sorted = new ArrayList<>(ring);
        sorted.sort(java.util.Comparator.comparingDouble(n -> angle.get(n.id)));
        double r = start;
        for (int iter = 0; iter < 60; iter++) {
            boolean ok = true;
            for (int i = 0; i < sorted.size() && ok; i++) {
                Scene.Node a = sorted.get(i), b = sorted.get((i + 1) % sorted.size());
                double aa = angle.get(a.id), ab = angle.get(b.id);
                double dx = Math.abs(r * (Math.cos(aa) - Math.cos(ab))), dy = Math.abs(r * (Math.sin(aa) - Math.sin(ab)));
                if (dx < (a.w + b.w) / 2 + 6 && dy < (a.h + b.h) / 2 + 4) ok = false;
            }
            if (ok) return r;
            r *= 1.08;
        }
        return r;
    }

    private static int collect(Tree t, String id, int d, List<String> leaves, Map<String, Integer> depth) {
        depth.put(id, d);
        List<String> kids = t.childrenOf(id);
        if (kids.isEmpty()) {
            leaves.add(id);
            return d;
        }
        int m = d;
        for (String c : kids) m = Math.max(m, collect(t, c, d + 1, leaves, depth));
        return m;
    }

    private static double angleOf(Tree t, String id, Map<String, Double> angle) {
        Double a = angle.get(id);
        if (a != null) return a;
        List<String> kids = t.childrenOf(id);
        double first = Double.NaN, last = 0;
        for (String c : kids) {
            double a2 = angleOf(t, c, angle);
            if (Double.isNaN(first)) first = a2;
            last = a2;
        }
        double v = (first + last) / 2;
        angle.put(id, v);
        return v;
    }

}
