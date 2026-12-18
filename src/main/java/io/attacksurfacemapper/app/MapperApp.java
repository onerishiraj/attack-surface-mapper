package io.attacksurfacemapper.app;

import io.attacksurfacemapper.assessment.Defaults;
import io.attacksurfacemapper.capture.CapturePipeline;
import io.attacksurfacemapper.capture.CaptureSettings;
import io.attacksurfacemapper.capture.DedupIndex;
import io.attacksurfacemapper.capture.RecordImporter;
import io.attacksurfacemapper.capture.ScopePolicy;
import io.attacksurfacemapper.domain.Normalizer;
import io.attacksurfacemapper.domain.ScopeCheck;
import io.attacksurfacemapper.graph.IngestConfig;
import io.attacksurfacemapper.graph.Ingestor;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.project.ProjectInfo;
import io.attacksurfacemapper.project.ProjectManager;
import io.attacksurfacemapper.project.ProjectStore;
import io.attacksurfacemapper.settings.Prefs;
import io.attacksurfacemapper.util.Json;
import io.attacksurfacemapper.util.Log;

import java.io.IOException;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Predicate;

/**
 * Burp-independent application service: owns the shared {@link ProjectModel}, the open project's store, the
 * ingestion pipeline and autosave. There is exactly one instance per loaded extension; every window and view
 * works on its model.
 */
public final class MapperApp implements AutoCloseable {
    public interface Listener {
        void projectChanged(ProjectInfo info);
    }

    private final ProjectManager projects;
    private final Prefs prefs;
    private final Predicate<String> burpScope;
    private final ProjectModel model = new ProjectModel();
    private final DedupIndex dedup = new DedupIndex();
    private final ScheduledExecutorService scheduler;
    private final List<Listener> listeners = new CopyOnWriteArrayList<>();

    private volatile ProjectStore store;
    private volatile Ingestor ingestor;
    private volatile CapturePipeline pipeline;
    private volatile CaptureSettings captureSettings = CaptureSettings.defaults();
    private volatile IngestConfig ingestConfig;
    private volatile ScopeCheck scope;
    private volatile String lastSaveError;
    private volatile boolean recoveredFromCrash;

    public MapperApp(Path home, Prefs prefs, Predicate<String> burpScope) throws IOException {
        this.projects = new ProjectManager(home);
        this.prefs = prefs;
        this.burpScope = burpScope;
        ClassLoader cl = getClass().getClassLoader();
        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, io.attacksurfacemapper.Product.SLUG + "-autosave");
            t.setDaemon(true);
            t.setContextClassLoader(cl);
            return t;
        });
        this.scope = ScopePolicy.build(captureSettings, burpScope);
        this.ingestConfig = IngestConfig.defaults((o, t) -> scope.inScope(o, t));
        scheduler.scheduleWithFixedDelay(this::autosave, 2, 2, TimeUnit.SECONDS);
    }

    public ProjectModel model() { return model; }
    public ProjectManager projects() { return projects; }
    public Prefs prefs() { return prefs; }
    public ProjectStore store() { return store; }
    public ProjectInfo current() { ProjectStore s = store; return s == null ? null : s.info(); }
    public CapturePipeline pipeline() { return pipeline; }
    public Ingestor ingestor() { return ingestor; }
    public DedupIndex dedup() { return dedup; }
    public CaptureSettings captureSettings() { return captureSettings; }
    public ScopeCheck scope() { return scope; }
    public IngestConfig ingestConfig() { return ingestConfig; }
    public String lastSaveError() { return lastSaveError; }
    public boolean recoveredFromCrash() { return recoveredFromCrash; }

    public void addListener(Listener l) { listeners.add(l); }

    /** Opens the last used project, or creates "Default assessment" on first use. */
    public synchronized ProjectInfo openInitial() throws IOException, SQLException {
        String last = prefs.get("project.last");
        ProjectInfo p = last == null ? null : projects.findById(last);
        if (p == null) {
            List<ProjectInfo> all = projects.list();
            p = all.isEmpty() ? projects.create("Default assessment") : all.get(0);
        }
        open(p);
        return p;
    }

    public synchronized void open(ProjectInfo info) throws SQLException {
        closeProject();
        dedup.clear();
        ProjectStore s = ProjectStore.open(info, model);
        long maxId = s.load(dedup);
        recoveredFromCrash = s.previousShutdownUnclean();
        if (recoveredFromCrash) Log.info("Project \"" + info.name() + "\" was not closed cleanly last time; last committed state restored");
        model.write(() -> Defaults.installIfEmpty(model));
        captureSettings = readCaptureSettings();
        rebuildConfig();
        ingestor = new Ingestor(model, () -> ingestConfig, new AtomicLong(maxId));
        pipeline = new CapturePipeline(ingestor, () -> captureSettings, dedup);
        store = s;
        prefs.put("project.last", info.id());
        Log.info("Opened project \"" + info.name() + "\" (" + model.read(model::endpointCount) + " endpoints)");
        listeners.forEach(l -> l.projectChanged(info));
    }

    private CaptureSettings readCaptureSettings() {
        String json = model.read(() -> model.setting("capture"));
        if (json == null) return CaptureSettings.defaults();
        try {
            return Json.read(json, CaptureSettings.class);
        } catch (IllegalArgumentException e) {
            Log.error("Stored capture settings unreadable; using defaults", e);
            return CaptureSettings.defaults();
        }
    }

    public Normalizer.Settings normalizationSettings() {
        String json = model.read(() -> model.setting("normalization"));
        if (json == null) return Normalizer.Settings.defaults();
        try {
            return Json.read(json, Normalizer.Settings.class);
        } catch (IllegalArgumentException e) {
            return Normalizer.Settings.defaults();
        }
    }

    public synchronized void setNormalizationSettings(Normalizer.Settings s) {
        model.write(() -> model.putSetting("normalization", Json.write(s)));
        rebuildConfig();
    }

    public synchronized void setCaptureSettings(CaptureSettings s) {
        captureSettings = s;
        model.write(() -> model.putSetting("capture", Json.write(s)));
        rebuildConfig();
    }

    public synchronized void setEdgeOptions(boolean referer, boolean links, boolean temporal) {
        model.write(() -> model.putSetting("edges", referer + "," + links + "," + temporal));
        rebuildConfig();
    }

    private void rebuildConfig() {
        scope = ScopePolicy.build(captureSettings, burpScope);
        ScopeCheck live = (o, t) -> scope.inScope(o, t);
        IngestConfig c = IngestConfig.defaults(live).withNormalizer(new Normalizer(normalizationSettings()));
        String edges = model.read(() -> model.setting("edges"));
        if (edges != null) {
            String[] p = edges.split(",");
            if (p.length == 3) c = c.withEdges(Boolean.parseBoolean(p[0]), Boolean.parseBoolean(p[1]), Boolean.parseBoolean(p[2]));
        }
        ingestConfig = c;
    }

    public RecordImporter newImporter(boolean inScopeOnly) {
        return new RecordImporter(ingestor, dedup, captureSettings.resourcePolicy(), inScopeOnly ? scope : null);
    }

    /** Writes pending changes now (also runs every 2 s). */
    public void saveNow() throws SQLException {
        ProjectStore s = store;
        if (s != null) s.flush();
    }

    private void autosave() {
        try {
            saveNow();
            lastSaveError = null;
        } catch (Throwable t) {
            if (lastSaveError == null) Log.error("Autosave failed (will retry)", t);
            lastSaveError = t.getClass().getSimpleName() + ": " + t.getMessage();
        }
    }

    private void closeProject() {
        CapturePipeline p = pipeline;
        if (p != null) {
            p.close();
            p.flushPending();
            pipeline = null;
        }
        ProjectStore s = store;
        store = null;
        if (s != null) {
            try {
                s.close();
            } catch (SQLException e) {
                Log.error("Closing project failed", e);
            }
        }
    }

    @Override
    public synchronized void close() {
        scheduler.shutdownNow();
        try {
            scheduler.awaitTermination(3, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        closeProject();
    }

    public boolean threadsStopped() {
        CapturePipeline p = pipeline;
        return scheduler.isTerminated() && (p == null || !p.workerAlive());
    }
}
