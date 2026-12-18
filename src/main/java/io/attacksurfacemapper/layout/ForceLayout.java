package io.attacksurfacemapper.layout;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.SplittableRandom;

/**
 * Deterministic force-directed layout (Fruchterman–Reingold forces, Barnes–Hut approximation for repulsion, O(n log n)
 * per iteration). Same scene and seed give the same picture: start positions come from a seeded generator over nodes
 * in scene order, and the iteration count depends only on the node count. The time budget is a safety net for huge
 * graphs on slow machines; when it cuts a run short, the result is still a valid (less relaxed) layout.
 * Pinned nodes keep their position and still attract their neighbours. Labels are wide, so the layout works in a
 * horizontally compressed space and finishes with an overlap-removal pass on the real node sizes.
 */
public final class ForceLayout {
    public static final double IDEAL = 60;
    private static final double X_STRETCH = 1.8;
    private static final double THETA = 0.9;

    public record Result(int iterations, long millis, boolean cutShort) {}

    public static final class Options {
        public long seed = 42;
        public int maxIterations = -1; // <0: chosen from the node count
        public long timeBudgetMs = 4000;
    }

    private ForceLayout() {}

    public static int iterationsFor(int n) {
        if (n <= 500) return 300;
        if (n <= 2000) return 200;
        if (n <= 10_000) return 100;
        if (n <= 30_000) return 60;
        return 40;
    }

    public static Result layout(Scene s, Options o) {
        long t0 = System.nanoTime();
        List<Scene.Node> nodes = s.nodes;
        int n = nodes.size();
        if (n == 0) return new Result(0, 0, false);
        Map<String, Integer> idx = new HashMap<>(n * 2);
        for (int i = 0; i < n; i++) idx.put(nodes.get(i).id, i);
        double[] x = new double[n], y = new double[n], dx = new double[n], dy = new double[n];
        boolean[] fixed = new boolean[n];
        SplittableRandom rnd = new SplittableRandom(o.seed);
        double spread = IDEAL * Math.sqrt(n) * 0.9;
        for (int i = 0; i < n; i++) {
            Scene.Node nd = nodes.get(i);
            double rx = rnd.nextDouble(), ry = rnd.nextDouble();
            if (nd.pinned) {
                fixed[i] = true;
                x[i] = nd.x / X_STRETCH;
                y[i] = nd.y;
            } else {
                // sunflower spiral plus jitter: even coverage, no two nodes on the same spot
                double r = spread * Math.sqrt((i + 0.5) / n), a = i * 2.399963229728653;
                x[i] = r * Math.cos(a) + (rx - 0.5) * 4;
                y[i] = r * Math.sin(a) + (ry - 0.5) * 4;
            }
        }
        List<int[]> edgeList = new ArrayList<>();
        java.util.Set<Long> seen = new java.util.HashSet<>();
        for (Scene.Edge e : s.edges) {
            Integer a = idx.get(e.from), b = idx.get(e.to);
            if (a == null || b == null || a.equals(b)) continue;
            int lo = Math.min(a, b), hi = Math.max(a, b);
            if (seen.add(((long) lo << 32) | hi)) edgeList.add(new int[]{lo, hi});
        }
        int[][] edges = edgeList.toArray(new int[0][]);
        int[] degree = new int[n];
        for (int[] e : edges) {
            degree[e[0]]++;
            degree[e[1]]++;
        }

        int iterations = o.maxIterations >= 0 ? o.maxIterations : iterationsFor(n);
        double k = IDEAL, k2 = k * k;
        double temp = spread / 8, cool = Math.pow(0.02, 1.0 / Math.max(1, iterations));
        long budget = o.timeBudgetMs * 1_000_000L;
        int done = 0;
        boolean cut = false;
        Quad tree = new Quad();
        for (int it = 0; it < iterations; it++) {
            if (it > 0 && System.nanoTime() - t0 > budget) {
                cut = true;
                break;
            }
            Arrays.fill(dx, 0);
            Arrays.fill(dy, 0);
            tree.build(x, y, n);
            for (int i = 0; i < n; i++) {
                if (fixed[i]) continue;
                tree.repulse(i, x[i], y[i], k2, dx, dy);
            }
            for (int[] e : edges) {
                int a = e[0], b = e[1];
                double ex = x[a] - x[b], ey = y[a] - y[b];
                double d = Math.max(0.01, Math.sqrt(ex * ex + ey * ey));
                double f = d * d / k / d;
                // hubs pull less per edge so they do not collapse their neighbourhood
                double fa = f / Math.sqrt(Math.max(1, degree[a])), fb = f / Math.sqrt(Math.max(1, degree[b]));
                dx[a] -= ex * fa;
                dy[a] -= ey * fa;
                dx[b] += ex * fb;
                dy[b] += ey * fb;
            }
            for (int i = 0; i < n; i++) {
                if (fixed[i]) continue;
                dx[i] -= x[i] * 0.004; // weak gravity keeps disconnected parts together
                dy[i] -= y[i] * 0.004;
                double d = Math.sqrt(dx[i] * dx[i] + dy[i] * dy[i]);
                if (d > 0) {
                    double step = Math.min(d, temp);
                    x[i] += dx[i] / d * step;
                    y[i] += dy[i] / d * step;
                }
            }
            temp *= cool;
            done++;
        }
        for (int i = 0; i < n; i++) {
            Scene.Node nd = nodes.get(i);
            if (fixed[i]) continue;
            nd.x = Math.round(x[i] * X_STRETCH);
            nd.y = Math.round(y[i]);
        }
        removeOverlaps(nodes, fixed, n <= 20_000 ? 12 : 4);
        return new Result(done, (System.nanoTime() - t0) / 1_000_000, cut);
    }

    /** Pushes overlapping node boxes apart along the axis of least overlap (uniform grid, neighbours only). */
    static void removeOverlaps(List<Scene.Node> nodes, boolean[] fixed, int passes) {
        int n = nodes.size();
        if (n < 2) return;
        double cw = 0, ch = 0;
        for (Scene.Node nd : nodes) {
            cw = Math.max(cw, nd.w + 8);
            ch = Math.max(ch, nd.h + 8);
        }
        for (int pass = 0; pass < passes; pass++) {
            Map<Long, List<Integer>> grid = new HashMap<>(n * 2);
            for (int i = 0; i < n; i++) {
                Scene.Node nd = nodes.get(i);
                grid.computeIfAbsent(key((long) Math.floor(nd.x / cw), (long) Math.floor(nd.y / ch)), q -> new ArrayList<>(4)).add(i);
            }
            boolean moved = false;
            for (int i = 0; i < n; i++) {
                Scene.Node a = nodes.get(i);
                long gx = (long) Math.floor(a.x / cw), gy = (long) Math.floor(a.y / ch);
                for (long ox = -1; ox <= 1; ox++) {
                    for (long oy = -1; oy <= 1; oy++) {
                        List<Integer> cell = grid.get(key(gx + ox, gy + oy));
                        if (cell == null) continue;
                        for (int j : cell) {
                            if (j <= i) continue;
                            Scene.Node b = nodes.get(j);
                            double px = (a.w + b.w) / 2 + 6 - Math.abs(a.x - b.x);
                            double py = (a.h + b.h) / 2 + 6 - Math.abs(a.y - b.y);
                            if (px <= 0 || py <= 0) continue;
                            boolean fa = fixed[i], fb = fixed[j];
                            if (fa && fb) continue;
                            double sa = fa ? 0 : fb ? 1 : 0.5, sb = 1 - sa;
                            if (py < px) {
                                double sgn = a.y < b.y || (a.y == b.y && i < j) ? -1 : 1;
                                a.y += sgn * py * sa;
                                b.y -= sgn * py * sb;
                            } else {
                                double sgn = a.x < b.x || (a.x == b.x && i < j) ? -1 : 1;
                                a.x += sgn * px * sa;
                                b.x -= sgn * px * sb;
                            }
                            moved = true;
                        }
                    }
                }
            }
            if (!moved) break;
        }
    }

    private static long key(long gx, long gy) { return (gx << 32) ^ (gy & 0xffffffffL); }

    /** Array-backed Barnes–Hut quadtree, rebuilt every iteration. */
    private static final class Quad {
        private double[] cx = new double[64], cy = new double[64], mass = new double[64], minX = new double[64], minY = new double[64], size = new double[64];
        private int[] child = new int[256], body = new int[64];
        private int count;
        private double[] px, py;
        private int[] stack = new int[128];

        void build(double[] x, double[] y, int n) {
            px = x;
            py = y;
            double lx = Double.MAX_VALUE, ly = Double.MAX_VALUE, hx = -Double.MAX_VALUE, hy = -Double.MAX_VALUE;
            for (int i = 0; i < n; i++) {
                lx = Math.min(lx, x[i]);
                ly = Math.min(ly, y[i]);
                hx = Math.max(hx, x[i]);
                hy = Math.max(hy, y[i]);
            }
            double sz = Math.max(hx - lx, hy - ly) + 1;
            count = 0;
            int root = alloc(lx, ly, sz);
            for (int i = 0; i < n; i++) insert(root, i, 0);
        }

        private int alloc(double x0, double y0, double sz) {
            if (count == mass.length) grow();
            int c = count++;
            minX[c] = x0;
            minY[c] = y0;
            size[c] = sz;
            mass[c] = 0;
            cx[c] = 0;
            cy[c] = 0;
            body[c] = -1;
            Arrays.fill(child, c * 4, c * 4 + 4, -1);
            return c;
        }

        private void grow() {
            int m = mass.length * 2;
            cx = Arrays.copyOf(cx, m);
            cy = Arrays.copyOf(cy, m);
            mass = Arrays.copyOf(mass, m);
            minX = Arrays.copyOf(minX, m);
            minY = Arrays.copyOf(minY, m);
            size = Arrays.copyOf(size, m);
            body = Arrays.copyOf(body, m);
            child = Arrays.copyOf(child, m * 4);
        }

        private boolean leaf(int c) {
            return child[c * 4] < 0 && child[c * 4 + 1] < 0 && child[c * 4 + 2] < 0 && child[c * 4 + 3] < 0;
        }

        private void insert(int c, int i, int depth) {
            double x = px[i], y = py[i];
            double m = mass[c];
            cx[c] = (cx[c] * m + x) / (m + 1);
            cy[c] = (cy[c] * m + y) / (m + 1);
            mass[c] = m + 1;
            if (m == 0) {
                body[c] = i;
                return;
            }
            if (depth > 40) return; // coincident points: keep aggregated mass, stop subdividing
            if (leaf(c) && body[c] >= 0) {
                int old = body[c];
                body[c] = -1;
                place(c, old, depth);
            }
            place(c, i, depth);
        }

        private void place(int c, int i, int depth) {
            double half = size[c] / 2;
            int q = (px[i] >= minX[c] + half ? 1 : 0) + (py[i] >= minY[c] + half ? 2 : 0);
            int ch = child[c * 4 + q];
            if (ch < 0) {
                double x0 = minX[c] + ((q & 1) != 0 ? half : 0), y0 = minY[c] + ((q & 2) != 0 ? half : 0);
                ch = alloc(x0, y0, half);
                child[c * 4 + q] = ch;
            }
            insert(ch, i, depth + 1);
        }

        void repulse(int i, double x, double y, double k2, double[] dx, double[] dy) {
            int sp = 0;
            stack[sp++] = 0;
            while (sp > 0) {
                int c = stack[--sp];
                if (mass[c] == 0) continue;
                double ex = x - cx[c], ey = y - cy[c];
                double d2 = ex * ex + ey * ey;
                boolean single = leaf(c);
                if (single && body[c] == i) continue;
                if (single || size[c] * size[c] < THETA * THETA * d2) {
                    if (d2 < 0.01) {
                        // coincident: deterministic nudge
                        ex = ((i * 31 + c) % 7) - 3 + 0.5;
                        ey = ((i * 17 + c) % 5) - 2 + 0.5;
                        d2 = ex * ex + ey * ey;
                    }
                    double f = k2 * mass[c] / d2;
                    dx[i] += ex * f;
                    dy[i] += ey * f;
                } else {
                    for (int q = 0; q < 4; q++) {
                        int ch = child[c * 4 + q];
                        if (ch >= 0) {
                            if (sp == stack.length) stack = Arrays.copyOf(stack, sp * 2);
                            stack[sp++] = ch;
                        }
                    }
                }
            }
        }
    }
}
