package io.attacksurfacemapper.layout;

import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.fixture.Synthetic;
import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.graph.Projections;
import io.attacksurfacemapper.model.EdgeType;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.assessment.Defaults;
import io.attacksurfacemapper.graph.GroupClassifier;
import org.junit.jupiter.api.Test;

import java.awt.geom.Rectangle2D;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.*;

class LayoutTest {
    static ProjectModel model(List<io.attacksurfacemapper.domain.HttpRecord> recs) {
        ProjectModel m = new ProjectModel();
        Fx.ingestor(m).ingest(recs);
        return m;
    }

    static void assertNoOverlap(Scene s) {
        List<Scene.Node> ns = new ArrayList<>(s.nodes);
        ns.sort((a, b) -> Double.compare(a.y, b.y));
        for (int i = 0; i < ns.size(); i++) {
            Rectangle2D a = ns.get(i).bounds();
            for (int j = i + 1; j < ns.size() && ns.get(j).y - ns.get(i).y < 200; j++) {
                Rectangle2D b = ns.get(j).bounds();
                Rectangle2D in = a.createIntersection(b);
                assertFalse(in.getWidth() > 0.5 && in.getHeight() > 0.5, "overlap " + ns.get(i).id + " / " + ns.get(j).id);
            }
        }
    }

    @Test
    void directoryTreeIsTidyDeterministicAndParentsCentred() {
        ProjectModel m = model(Fx.regressionFlows());
        EndpointFilter f = new EndpointFilter();
        Projections.Options o = new Projections.Options();
        Projections.TreeResult r1 = m.read(() -> Projections.hierarchy(m, f, o, Projections.TextMeasure.APPROX, false));
        Projections.TreeResult r2 = m.read(() -> Projections.hierarchy(m, f, o, Projections.TextMeasure.APPROX, false));
        assertNoOverlap(r1.scene());
        assertEquals(r1.scene().structureHash(), r2.scene().structureHash());
        for (int i = 0; i < r1.scene().nodes.size(); i++) {
            assertEquals(r1.scene().nodes.get(i).x, r2.scene().nodes.get(i).x);
            assertEquals(r1.scene().nodes.get(i).y, r2.scene().nodes.get(i).y);
        }
        Scene s = r1.scene();
        for (var en : r1.tree().children.entrySet()) {
            Scene.Node p = s.node(en.getKey());
            double min = Double.MAX_VALUE, max = -Double.MAX_VALUE;
            for (String c : en.getValue()) {
                Scene.Node cn = s.node(c);
                assertTrue(cn.x > p.x, "children to the right of parent");
                min = Math.min(min, cn.y);
                max = Math.max(max, cn.y);
            }
            assertEquals((min + max) / 2, p.y, 0.001, "parent centred on children");
        }
        assertTrue(s.nodes.stream().anyMatch(n -> n.kind == Scene.NodeKind.ORIGIN && n.label.equals("https://app.acme.test:8443")));
    }

    @Test
    void radialRingsGrowWithDepth() {
        ProjectModel m = model(Fx.regressionFlows());
        Scene s = m.read(() -> Projections.hierarchy(m, new EndpointFilter(), new Projections.Options(), Projections.TextMeasure.APPROX, true).scene());
        double prev = -1;
        for (int d = 1; d <= 3; d++) {
            final int depth = d;
            double r = s.nodes.stream().filter(n -> n.depth == depth).mapToDouble(n -> Math.hypot(n.x, n.y)).average().orElse(prev + 1);
            assertTrue(r > prev, "ring " + d);
            prev = r;
        }
    }

    @Test
    void collapsedFoldersCountHiddenEndpointsAndOverlaysAggregateOntoThem() {
        ProjectModel m = model(Synthetic.app(3000, 7));
        Projections.Options o = new Projections.Options();
        o.autoExpandBudget = 50;
        o.overlay.add(EdgeType.LINKS);
        Scene s = m.read(() -> Projections.hierarchy(m, new EndpointFilter(), o, Projections.TextMeasure.APPROX, false).scene());
        assertTrue(s.nodes.size() <= 50 + 70, "budget respected: " + s.nodes.size());
        long shown = s.nodes.stream().filter(n -> n.kind == Scene.NodeKind.ENDPOINT).count();
        int hidden = s.nodes.stream().filter(n -> n.collapsed).mapToInt(n -> n.hiddenChildren).sum();
        // hidden counts of nested collapsed folders are never double counted (collapsed folders are not expanded further)
        assertEquals(3000, shown + hidden);

        String someFolder = s.nodes.stream().filter(n -> n.collapsed && n.kind == Scene.NodeKind.FOLDER).findFirst().orElseThrow().id;
        o.expanded.add(someFolder);
        Scene s2 = m.read(() -> Projections.hierarchy(m, new EndpointFilter(), o, Projections.TextMeasure.APPROX, false).scene());
        assertFalse(s2.node(someFolder).collapsed, "explicit expand wins over the budget");
    }

    @Test
    void clustersDoNotOverlapAndContainMembers() {
        ProjectModel m = model(Fx.regressionFlows());
        m.write(() -> {
            Defaults.groups().forEach(m::putGroup);
            GroupClassifier.classify(m, new ArrayList<>(m.endpoints()));
        });
        Scene s = m.read(() -> Projections.functions(m, new EndpointFilter(), new Projections.Options(), Projections.TextMeasure.APPROX));
        for (int i = 0; i < s.regions.size(); i++)
            for (int j = i + 1; j < s.regions.size(); j++)
                assertFalse(s.regions.get(i).bounds().intersects(s.regions.get(j).bounds()), "regions overlap");
        assertNoOverlap(s);
        assertTrue(s.regions.stream().anyMatch(r -> r.label.startsWith("Identity")));
        assertTrue(s.regions.stream().anyMatch(r -> r.id.equals("g:uncategorized")));
    }

    @Test
    void layeredLayoutOrdersDagLeftToRightAndSurvivesCycles() {
        Scene s = new Scene();
        for (String id : List.of("a", "b", "c", "d")) {
            Scene.Node n = s.add(new Scene.Node(id, Scene.NodeKind.STEP, id));
            n.w = 80;
            n.h = 26;
        }
        s.edges.add(new Scene.Edge("a", "b", "WORKFLOW", Scene.EdgeStyle.SOLID, true));
        s.edges.add(new Scene.Edge("b", "c", "WORKFLOW", Scene.EdgeStyle.SOLID, true));
        s.edges.add(new Scene.Edge("a", "d", "WORKFLOW", Scene.EdgeStyle.SOLID, true));
        s.edges.add(new Scene.Edge("c", "a", "WORKFLOW", Scene.EdgeStyle.SOLID, true)); // cycle
        LayeredLayout.layout(s);
        assertTrue(s.node("a").x < s.node("b").x && s.node("b").x < s.node("c").x);
        assertTrue(s.node("a").x < s.node("d").x);
        assertNoOverlap(s);
    }

    @Test
    void scaleBenchmark() {
        StringBuilder report = new StringBuilder();
        for (int n : new int[]{1_000, 10_000, 50_000}) {
            List<io.attacksurfacemapper.domain.HttpRecord> recs = Synthetic.app(n, 42);
            ProjectModel m = new ProjectModel();
            long t0 = System.nanoTime();
            Fx.ingestor(m).ingest(recs);
            long ingest = (System.nanoTime() - t0) / 1_000_000;
            Projections.Options o = new Projections.Options();
            long t1 = System.nanoTime();
            Scene auto = m.read(() -> Projections.hierarchy(m, new EndpointFilter(), o, Projections.TextMeasure.APPROX, false).scene());
            long autoMs = (System.nanoTime() - t1) / 1_000_000;
            o.autoExpandBudget = Integer.MAX_VALUE;
            long t2 = System.nanoTime();
            Scene full = m.read(() -> Projections.hierarchy(m, new EndpointFilter(), o, Projections.TextMeasure.APPROX, false).scene());
            long fullMs = (System.nanoTime() - t2) / 1_000_000;
            long t3 = System.nanoTime();
            SpatialIndex idx = new SpatialIndex(full, 240);
            int hits = idx.query(new Rectangle2D.Double(0, 0, 1600, 900)).size();
            long idxMs = (System.nanoTime() - t3) / 1_000_000;
            assertEquals(n, m.read(m::endpointCount));
            assertTrue(fullMs < 8_000, "full layout of " + n + " took " + fullMs + " ms");
            assertTrue(hits > 0);
            report.append(String.format(Locale.ROOT, "%,d endpoints: ingest %d ms, auto-expanded projection+layout %d ms (%d nodes), "
                    + "fully expanded %d ms (%d nodes), spatial index %d ms%n", n, ingest, autoMs, auto.nodes.size(), fullMs, full.nodes.size(), idxMs));
        }
        System.out.print(report);
        try {
            java.nio.file.Files.createDirectories(java.nio.file.Path.of("build"));
            java.nio.file.Files.writeString(java.nio.file.Path.of("build", "layout-benchmark.txt"), report.toString());
        } catch (java.io.IOException e) {
            throw new RuntimeException(e);
        }
    }
}
