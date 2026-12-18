package io.attacksurfacemapper.layout;

import java.util.List;

/** Packs labelled clusters (regions) of member nodes into rows: members on a grid inside each region. */
public final class ClusterLayout {
    public record Cluster(Scene.Region region, List<Scene.Node> members) {}

    private static final double PAD = 16;
    private static final double HEADER = 30;
    private static final double GAP = 28;
    private static final double CELL_GAP = 10;

    private ClusterLayout() {}

    public static void layout(List<Cluster> clusters) {
        double totalArea = 0;
        for (Cluster c : clusters) {
            size(c);
            totalArea += (c.region().w + GAP) * (c.region().h + GAP);
        }
        double rowLimit = Math.max(900, Math.sqrt(totalArea) * 1.6);
        double x = 0, y = 0, rowH = 0;
        for (Cluster c : clusters) {
            Scene.Region r = c.region();
            if (x > 0 && x + r.w > rowLimit) {
                x = 0;
                y += rowH + GAP;
                rowH = 0;
            }
            r.x = x;
            r.y = y;
            placeMembers(c);
            x += r.w + GAP;
            rowH = Math.max(rowH, r.h);
        }
    }

    private static void size(Cluster c) {
        int n = c.members().size();
        double cw = 120, ch = 26;
        for (Scene.Node m : c.members()) {
            cw = Math.max(cw, m.w);
            ch = Math.max(ch, m.h);
        }
        int cols = Math.max(1, (int) Math.ceil(Math.sqrt(n * ch / cw * 2.2)));
        cols = Math.min(cols, Math.max(1, n));
        int rows = Math.max(1, (int) Math.ceil(n / (double) cols));
        Scene.Region r = c.region();
        r.w = Math.max(220, cols * (cw + CELL_GAP) - CELL_GAP + 2 * PAD);
        r.h = HEADER + rows * (ch + CELL_GAP) - CELL_GAP + 2 * PAD;
    }

    private static void placeMembers(Cluster c) {
        Scene.Region r = c.region();
        double cw = 120, ch = 26;
        for (Scene.Node m : c.members()) {
            cw = Math.max(cw, m.w);
            ch = Math.max(ch, m.h);
        }
        int cols = Math.max(1, (int) Math.floor((r.w - 2 * PAD + CELL_GAP) / (cw + CELL_GAP)));
        int i = 0;
        for (Scene.Node m : c.members()) {
            int col = i % cols, row = i / cols;
            m.x = r.x + PAD + col * (cw + CELL_GAP) + m.w / 2;
            m.y = r.y + HEADER + PAD + row * (ch + CELL_GAP) + ch / 2;
            m.order = i++;
        }
    }
}
