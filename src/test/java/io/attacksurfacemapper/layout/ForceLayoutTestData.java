package io.attacksurfacemapper.layout;

import java.util.SplittableRandom;

/** Synthetic clustered graphs for layout tests and benchmarks. */
public final class ForceLayoutTestData {
    private ForceLayoutTestData() {}

    /** Clusters of {@code size} nodes joined in a ring, plus a few cross links. */
    public static Scene clusters(int clusters, int size, long seed) {
        Scene s = new Scene();
        SplittableRandom r = new SplittableRandom(seed);
        for (int c = 0; c < clusters; c++) {
            for (int i = 0; i < size; i++) {
                Scene.Node n = new Scene.Node("n" + c + "-" + i, Scene.NodeKind.ENDPOINT, "GET /c" + c + "/item" + i);
                n.w = 120 + r.nextInt(80);
                n.h = 26;
                s.add(n);
                if (i > 0) s.edges.add(new Scene.Edge("n" + c + "-" + (i - 1), "n" + c + "-" + i, "LINKS", Scene.EdgeStyle.SOLID, false));
            }
            s.edges.add(new Scene.Edge("n" + c + "-0", "n" + c + "-" + (size - 1), "LINKS", Scene.EdgeStyle.SOLID, false));
            if (c > 0 && r.nextInt(3) == 0) s.edges.add(new Scene.Edge("n" + (c - 1) + "-0", "n" + c + "-0", "LINKS", Scene.EdgeStyle.SOLID, false));
        }
        return s;
    }

}
