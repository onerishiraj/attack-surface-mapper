package io.attacksurfacemapper.bench;

import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.export.DataFormats;
import io.attacksurfacemapper.export.ExportBuilder;
import io.attacksurfacemapper.export.ExportOptions;
import io.attacksurfacemapper.fixture.Synthetic;
import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.graph.Projections;
import io.attacksurfacemapper.layout.Scene;
import io.attacksurfacemapper.settings.Prefs;
import io.attacksurfacemapper.ui.Theme;
import io.attacksurfacemapper.ui.graph.GraphCanvas;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.api.io.TempDir;

import java.awt.Font;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end benchmarks on synthetic data: ingest throughput, heap per endpoint, SQLite flush, paint time per frame,
 * redacted bundle export. Run with {@code ./gradlew test -Pbench --tests io.attacksurfacemapper.bench.BenchmarkTest}; the
 * report goes to build/benchmark.txt.
 */
@EnabledIfSystemProperty(named = "bench", matches = "true")
class BenchmarkTest {
    @TempDir
    Path home;

    @Test
    void endToEnd() throws Exception {
        StringBuilder r = new StringBuilder();
        r.append(String.format(Locale.ROOT, "JVM %s %s, max heap %d MB, %d CPUs%n", System.getProperty("java.vm.name"),
                System.getProperty("java.version"), Runtime.getRuntime().maxMemory() >> 20, Runtime.getRuntime().availableProcessors()));
        r.append("| Endpoints | Records | Ingest | Records/s | Heap after ingest | SQLite first flush | DB size | Paint fit (auto) | Paint fit (full) | Paint 1:1 (full) | Bundle export | Threat model (all scenarios) |\n");
        r.append("|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n");
        Theme theme = Theme.of(Theme.Mode.DARK, new Font("Dialog", Font.PLAIN, 12), new Font("Monospaced", Font.PLAIN, 12));
        for (int n : new int[]{1_000, 10_000, 50_000}) {
            List<HttpRecord> recs = Synthetic.app(n, 7);
            Path h = home.resolve("h" + n);
            MapperApp app = new MapperApp(h, new Prefs.Memory(), u -> true);
            try {
                app.openInitial();
                long heap0 = usedHeap();
                long t0 = System.nanoTime();
                for (int i = 0; i < recs.size(); i += 500) app.ingestor().ingest(recs.subList(i, Math.min(recs.size(), i + 500)));
                long ingestMs = ms(t0);
                long heap = usedHeap() - heap0;
                long t1 = System.nanoTime();
                app.saveNow();
                long flushMs = ms(t1);
                long db = Files.size(app.current().database());
                var m = app.model();
                Projections.Options o = new Projections.Options();
                Scene auto = m.read(() -> Projections.hierarchy(m, new EndpointFilter(), o, Projections.TextMeasure.APPROX, false).scene());
                o.autoExpandBudget = Integer.MAX_VALUE;
                Scene full = m.read(() -> Projections.hierarchy(m, new EndpointFilter(), o, Projections.TextMeasure.APPROX, false).scene());
                double pAuto = paint(theme, auto, false), pFull = paint(theme, full, false), pOne = paint(theme, full, true);
                long t2 = System.nanoTime();
                var d = ExportBuilder.build(m, app.store(), "bench", ExportOptions.defaults());
                try (OutputStream out = Files.newOutputStream(h.resolve("b.zip"))) {
                    DataFormats.bundle(d, out);
                }
                long exportMs = ms(t2);
                long t3 = System.nanoTime();
                int scenarios = io.attacksurfacemapper.ui.views.ThreatModelView.build(m, new EndpointFilter()).size();
                long threatMs = ms(t3);
                r.append(String.format(Locale.ROOT, "| %,d | %,d | %,d ms | %,.0f | %,d MB | %,d ms | %,d MB | %.1f ms | %.1f ms | %.1f ms | %,d ms | %,d ms (%,d) |%n", n,
                        recs.size(), ingestMs, recs.size() * 1000.0 / Math.max(1, ingestMs), heap >> 20, flushMs, db >> 20, pAuto, pFull, pOne, exportMs,
                        threatMs, scenarios));
                assertTrue(pOne < 1000, "a frame at 1:1 must stay interactive");
            } finally {
                app.close();
            }
        }
        System.out.print(r);
        Files.createDirectories(Path.of("build"));
        Files.writeString(Path.of("build", "benchmark.txt"), r.toString());
    }

    /** Median of 7 frames at 1600×900 after 3 warm-up frames. */
    static double paint(Theme t, Scene s, boolean oneToOne) {
        GraphCanvas c = new GraphCanvas(t);
        c.setSize(1600, 900);
        c.setScene(s, false);
        c.fit();
        if (oneToOne) c.resetZoom();
        BufferedImage img = new BufferedImage(1600, 900, BufferedImage.TYPE_INT_RGB);
        double[] times = new double[10];
        for (int i = 0; i < times.length; i++) {
            Graphics2D g = img.createGraphics();
            long t0 = System.nanoTime();
            c.paintScene(g, 1600, 900, true);
            times[i] = (System.nanoTime() - t0) / 1e6;
            g.dispose();
        }
        double[] tail = Arrays.copyOfRange(times, 3, times.length);
        Arrays.sort(tail);
        return tail[tail.length / 2];
    }

    /** Force-directed layout alone, on clustered synthetic graphs (sparse, like real link/redirect graphs). */
    @Test
    void forceLayout() throws Exception {
        StringBuilder r = new StringBuilder("| Nodes | Edges | Iterations | Layout | Paint fit |\n|---:|---:|---:|---:|---:|\n");
        Theme theme = Theme.of(Theme.Mode.DARK, new Font("Dialog", Font.PLAIN, 12), new Font("Monospaced", Font.PLAIN, 12));
        for (int n : new int[]{1_000, 10_000, 50_000}) {
            io.attacksurfacemapper.layout.Scene s = io.attacksurfacemapper.layout.ForceLayoutTestData.clusters(n / 20, 20, 7);
            var res = io.attacksurfacemapper.layout.ForceLayout.layout(s, new io.attacksurfacemapper.layout.ForceLayout.Options());
            double paint = paint(theme, s, false);
            r.append(String.format(Locale.ROOT, "| %,d | %,d | %d%s | %,d ms | %.1f ms |%n", s.nodes.size(), s.edges.size(), res.iterations(),
                    res.cutShort() ? " (time budget)" : "", res.millis(), paint));
        }
        Files.writeString(Path.of("build", "benchmark-force.txt"), r.toString());
    }

    static long usedHeap() throws InterruptedException {
        for (int i = 0; i < 3; i++) {
            System.gc();
            Thread.sleep(50);
        }
        return ManagementFactory.getMemoryMXBean().getHeapMemoryUsage().getUsed();
    }

    static long ms(long t0) {
        return (System.nanoTime() - t0) / 1_000_000;
    }
}
