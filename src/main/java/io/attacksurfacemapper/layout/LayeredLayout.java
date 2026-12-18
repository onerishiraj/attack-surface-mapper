package io.attacksurfacemapper.layout;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Layered (Sugiyama-style) left-to-right layout for workflows: cycles broken by DFS, longest-path layering,
 * barycentre ordering sweeps. Node input order (chronological for recordings) is the initial order, so equal
 * inputs give equal pictures.
 */
public final class LayeredLayout {
    public static final double LAYER_GAP = 70;
    public static final double NODE_GAP = 18;

    private LayeredLayout() {}

    public static void layout(Scene scene) {
        List<Scene.Node> nodes = scene.nodes;
        if (nodes.isEmpty()) return;
        Map<String, Integer> idx = new HashMap<>();
        for (int i = 0; i < nodes.size(); i++) idx.put(nodes.get(i).id, i);
        int n = nodes.size();
        List<List<Integer>> out = new ArrayList<>(), in = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            out.add(new ArrayList<>());
            in.add(new ArrayList<>());
        }
        Set<Long> seenEdge = new HashSet<>();
        for (Scene.Edge e : scene.edges) {
            Integer a = idx.get(e.from), b = idx.get(e.to);
            if (a == null || b == null || a.equals(b)) continue;
            if (seenEdge.add(((long) a << 32) | b)) out.get(a).add(b);
        }
        // break cycles: reverse DFS back edges
        int[] state = new int[n];
        List<int[]> dag = new ArrayList<>();
        for (int s = 0; s < n; s++) {
            if (state[s] != 0) continue;
            Deque<int[]> stack = new ArrayDeque<>();
            stack.push(new int[]{s, 0});
            state[s] = 1;
            while (!stack.isEmpty()) {
                int[] top = stack.peek();
                List<Integer> succ = out.get(top[0]);
                if (top[1] < succ.size()) {
                    int v = succ.get(top[1]++);
                    if (state[v] == 1) dag.add(new int[]{v, top[0]});
                    else {
                        dag.add(new int[]{top[0], v});
                        if (state[v] == 0) {
                            state[v] = 1;
                            stack.push(new int[]{v, 0});
                        }
                    }
                } else {
                    state[top[0]] = 2;
                    stack.pop();
                }
            }
        }
        List<List<Integer>> succ = new ArrayList<>(), pred = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            succ.add(new ArrayList<>());
            pred.add(new ArrayList<>());
        }
        int[] indeg = new int[n];
        for (int[] e : dag) {
            succ.get(e[0]).add(e[1]);
            pred.get(e[1]).add(e[0]);
            indeg[e[1]]++;
        }
        // longest-path layering in topological order
        int[] layer = new int[n];
        Deque<Integer> q = new ArrayDeque<>();
        for (int i = 0; i < n; i++) if (indeg[i] == 0) q.add(i);
        while (!q.isEmpty()) {
            int v = q.poll();
            for (int w : succ.get(v)) {
                layer[w] = Math.max(layer[w], layer[v] + 1);
                if (--indeg[w] == 0) q.add(w);
            }
        }
        int maxLayer = 0;
        for (int l : layer) maxLayer = Math.max(maxLayer, l);
        List<List<Integer>> layers = new ArrayList<>();
        for (int l = 0; l <= maxLayer; l++) layers.add(new ArrayList<>());
        for (int i = 0; i < n; i++) layers.get(layer[i]).add(i);
        double[] pos = new double[n];
        for (List<Integer> l : layers) for (int i = 0; i < l.size(); i++) pos[l.get(i)] = i;
        for (int sweep = 0; sweep < 4; sweep++) {
            boolean down = sweep % 2 == 0;
            for (int li = down ? 1 : maxLayer - 1; down ? li <= maxLayer : li >= 0; li += down ? 1 : -1) {
                List<Integer> l = layers.get(li);
                Map<Integer, Double> bary = new HashMap<>();
                for (int v : l) {
                    List<Integer> nb = down ? pred.get(v) : succ.get(v);
                    bary.put(v, nb.isEmpty() ? pos[v] : nb.stream().mapToDouble(x -> pos[x]).average().orElse(pos[v]));
                }
                l.sort(Comparator.comparingDouble(bary::get));
                for (int i = 0; i < l.size(); i++) pos[l.get(i)] = i;
            }
        }
        // long, narrow flows (typical recordings) wrap into rows ("serpentine") so they fit a landscape screen
        int maxWidth = 0;
        for (List<Integer> l : layers) maxWidth = Math.max(maxWidth, l.size());
        int perRow = layers.size() > 6 && maxWidth <= 3 ? Math.max(3, (int) Math.ceil(Math.sqrt(layers.size() * 1.3))) : Integer.MAX_VALUE;
        double rowHeight = 0;
        for (List<Integer> l : layers) {
            double h = 0;
            for (int v : l) h += nodes.get(v).h + NODE_GAP;
            rowHeight = Math.max(rowHeight, h);
        }
        rowHeight += 50;
        double x = 0;
        double rowY = 0;
        int inRow = 0;
        int order = 0;
        for (List<Integer> l : layers) {
            if (inRow == perRow) {
                inRow = 0;
                x = 0;
                rowY += rowHeight;
            }
            inRow++;
            double maxW = 0, total = 0;
            for (int v : l) {
                maxW = Math.max(maxW, nodes.get(v).w);
                total += nodes.get(v).h + NODE_GAP;
            }
            double y = rowY - total / 2;
            for (int v : l) {
                Scene.Node nd = nodes.get(v);
                nd.x = x + nd.w / 2;
                nd.y = y + nd.h / 2;
                nd.depth = layer[v];
                nd.order = order++;
                y += nd.h + NODE_GAP;
            }
            x += maxW + LAYER_GAP;
        }
    }
}
