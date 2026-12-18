package io.attacksurfacemapper.layout;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ForceLayoutTest {
    static Scene clusters(int clusters, int size, long seed) { return ForceLayoutTestData.clusters(clusters, size, seed); }

    @Test
    void sameInputGivesSamePicture() {
        Scene a = clusters(6, 12, 1), b = clusters(6, 12, 1);
        ForceLayout.layout(a, new ForceLayout.Options());
        ForceLayout.layout(b, new ForceLayout.Options());
        for (int i = 0; i < a.nodes.size(); i++) {
            assertEquals(a.nodes.get(i).x, b.nodes.get(i).x, 0.0);
            assertEquals(a.nodes.get(i).y, b.nodes.get(i).y, 0.0);
        }
    }

    @Test
    void connectedNodesEndUpCloserThanUnrelatedOnes() {
        Scene s = clusters(5, 10, 2);
        ForceLayout.Result r = ForceLayout.layout(s, new ForceLayout.Options());
        assertEquals(ForceLayout.iterationsFor(50), r.iterations());
        double within = 0, across = 0;
        int nw = 0, na = 0;
        for (Scene.Node a : s.nodes) {
            for (Scene.Node b : s.nodes) {
                if (a == b) continue;
                double d = Math.hypot(a.x - b.x, a.y - b.y);
                if (a.id.split("-")[0].equals(b.id.split("-")[0])) { within += d; nw++; } else { across += d; na++; }
            }
        }
        assertTrue(within / nw < 0.7 * (across / na), "clusters are visible: " + within / nw + " vs " + across / na);
    }

    @Test
    void pinnedNodesStayAndBoxesDoNotOverlap() {
        Scene s = clusters(4, 15, 3);
        Scene.Node pin = s.nodes.get(7);
        pin.pinned = true;
        pin.x = 5000;
        pin.y = -3000;
        ForceLayout.layout(s, new ForceLayout.Options());
        assertEquals(5000, pin.x, 0.0);
        assertEquals(-3000, pin.y, 0.0);
        List<Scene.Node> ns = s.nodes;
        int overlaps = 0;
        for (int i = 0; i < ns.size(); i++) {
            for (int j = i + 1; j < ns.size(); j++) {
                if (ns.get(i).bounds().intersects(ns.get(j).bounds())) overlaps++;
            }
        }
        assertEquals(0, overlaps, "labels never sit on top of each other");
    }

    @Test
    void degenerateInputsAreHandled() {
        Scene empty = new Scene();
        assertEquals(0, ForceLayout.layout(empty, new ForceLayout.Options()).iterations());
        Scene one = new Scene();
        Scene.Node n = new Scene.Node("a", Scene.NodeKind.ENDPOINT, "a");
        n.w = 80;
        n.h = 26;
        one.add(n);
        ForceLayout.layout(one, new ForceLayout.Options());
        assertFalse(Double.isNaN(n.x) || Double.isNaN(n.y));
        Scene dupes = clusters(1, 30, 4);
        dupes.edges.add(new Scene.Edge("n0-1", "n0-1", "LINKS", Scene.EdgeStyle.SOLID, false));
        dupes.edges.add(new Scene.Edge("n0-1", "missing", "LINKS", Scene.EdgeStyle.SOLID, false));
        ForceLayout.layout(dupes, new ForceLayout.Options());
        assertTrue(dupes.nodes.stream().noneMatch(x -> Double.isNaN(x.x) || Double.isInfinite(x.y)));
    }

    @Test
    void largeGraphsFinishWithinTheBudget() {
        Scene s = clusters(500, 20, 5); // 10,000 nodes
        ForceLayout.Options o = new ForceLayout.Options();
        ForceLayout.Result r = ForceLayout.layout(s, o);
        assertTrue(r.millis() < o.timeBudgetMs + 3000, r.toString());
        assertTrue(r.iterations() > 0);
    }
}
