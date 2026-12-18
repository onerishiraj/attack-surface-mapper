package io.attacksurfacemapper.layout;

import java.awt.geom.Rectangle2D;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Uniform grid over node bounds for culling and hit testing; O(visible) queries at any graph size. */
public final class SpatialIndex {
    private final double cell;
    private final Map<Long, List<Scene.Node>> grid = new HashMap<>();

    public SpatialIndex(Scene scene, double cell) {
        this.cell = cell;
        for (Scene.Node n : scene.nodes) {
            int x0 = (int) Math.floor((n.x - n.w / 2) / cell), x1 = (int) Math.floor((n.x + n.w / 2) / cell);
            int y0 = (int) Math.floor((n.y - n.h / 2) / cell), y1 = (int) Math.floor((n.y + n.h / 2) / cell);
            for (int gx = x0; gx <= x1; gx++) for (int gy = y0; gy <= y1; gy++) grid.computeIfAbsent(key(gx, gy), k -> new ArrayList<>()).add(n);
        }
    }

    private static long key(int x, int y) {
        return ((long) x << 32) ^ (y & 0xffffffffL);
    }

    public List<Scene.Node> query(Rectangle2D r) {
        int x0 = (int) Math.floor(r.getMinX() / cell), x1 = (int) Math.floor(r.getMaxX() / cell);
        int y0 = (int) Math.floor(r.getMinY() / cell), y1 = (int) Math.floor(r.getMaxY() / cell);
        long cells = (long) (x1 - x0 + 1) * (y1 - y0 + 1);
        List<Scene.Node> out = new ArrayList<>();
        java.util.Set<Scene.Node> seen = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        if (cells > grid.size()) {
            for (List<Scene.Node> l : grid.values()) for (Scene.Node n : l) if (seen.add(n) && n.bounds().intersects(r)) out.add(n);
        } else {
            for (int gx = x0; gx <= x1; gx++) {
                for (int gy = y0; gy <= y1; gy++) {
                    List<Scene.Node> l = grid.get(key(gx, gy));
                    if (l == null) continue;
                    for (Scene.Node n : l) if (seen.add(n) && n.bounds().intersects(r)) out.add(n);
                }
            }
        }
        return out;
    }

    /** Topmost node containing the point (last drawn wins). */
    public Scene.Node hit(double x, double y) {
        List<Scene.Node> l = grid.get(key((int) Math.floor(x / cell), (int) Math.floor(y / cell)));
        if (l == null) return null;
        for (int i = l.size() - 1; i >= 0; i--) if (l.get(i).contains(x, y)) return l.get(i);
        return null;
    }
}
