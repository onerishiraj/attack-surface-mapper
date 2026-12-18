package io.attacksurfacemapper.model;

import io.attacksurfacemapper.assessment.Finding;
import io.attacksurfacemapper.assessment.Role;
import io.attacksurfacemapper.assessment.TestCategory;
import io.attacksurfacemapper.assessment.TestResult;
import io.attacksurfacemapper.domain.EvidenceLevel;
import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.domain.Operation;
import io.attacksurfacemapper.domain.Origin;
import io.attacksurfacemapper.domain.ParamObservation;
import io.attacksurfacemapper.domain.Provenance;
import io.attacksurfacemapper.domain.ResourceKind;

import java.util.ArrayList;
import java.util.Collection;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Supplier;

/**
 * Canonical in-memory project state shared by every view and window. All mutation happens inside
 * {@link #write}; readers use {@link #read}. Listeners are notified after the lock is released.
 */
public final class ProjectModel {
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    private final List<ModelListener> listeners = new CopyOnWriteArrayList<>();

    private final Map<String, Endpoint> endpoints = new HashMap<>();
    private final Map<String, Edge> edges = new HashMap<>();
    private final Map<String, Set<String>> adjacency = new HashMap<>();
    private final Map<String, Annotation> annotations = new HashMap<>();
    private final Map<String, FunctionGroup> groups = new LinkedHashMap<>();
    private final Map<String, Role> roles = new LinkedHashMap<>();
    private final List<TestCategory> categories = new ArrayList<>();
    private final Map<String, TestResult> tests = new HashMap<>();
    private final Map<String, Finding> findings = new LinkedHashMap<>();
    private final Map<String, io.attacksurfacemapper.assessment.AiAnalysis> analyses = new LinkedHashMap<>();
    private final Map<String, Recording> recordings = new LinkedHashMap<>();
    private final Map<String, Snapshot> snapshots = new LinkedHashMap<>();
    private final Map<String, Map<String, LayoutPos>> layouts = new HashMap<>();
    private final Map<String, String> settings = new HashMap<>();

    private final EnumMap<ChangeKind, Set<String>> dirty = new EnumMap<>(ChangeKind.class);
    private final EnumMap<ChangeKind, Set<String>> deleted = new EnumMap<>(ChangeKind.class);
    private final List<HttpRecord> newRecords = new ArrayList<>();
    private final EnumSet<ChangeKind> pendingKinds = EnumSet.noneOf(ChangeKind.class);
    private long seq;

    public void addListener(ModelListener l) { listeners.add(l); }
    public void removeListener(ModelListener l) { listeners.remove(l); }

    public <T> T read(Supplier<T> s) {
        lock.readLock().lock();
        try {
            return s.get();
        } finally {
            lock.readLock().unlock();
        }
    }

    public void write(Runnable r) {
        write(() -> {
            r.run();
            return null;
        });
    }

    public <T> T write(Supplier<T> s) {
        Set<ChangeKind> kinds;
        long at;
        T result;
        lock.writeLock().lock();
        try {
            result = s.get();
            kinds = pendingKinds.isEmpty() ? Set.of() : EnumSet.copyOf(pendingKinds);
            pendingKinds.clear();
            at = seq;
        } finally {
            lock.writeLock().unlock();
        }
        if (!kinds.isEmpty()) {
            for (ModelListener l : listeners) {
                try {
                    l.modelChanged(kinds, at);
                } catch (RuntimeException e) {
                    // a faulty listener must not break ingestion; it is reported by the UI error handler
                    Thread.getDefaultUncaughtExceptionHandler();
                }
            }
        }
        return result;
    }

    private void requireWrite() {
        if (!lock.isWriteLockedByCurrentThread()) throw new IllegalStateException("model mutation outside write()");
    }

    private void touch(ChangeKind kind, String id) {
        requireWrite();
        seq++;
        pendingKinds.add(kind);
        if (id != null) {
            dirty.computeIfAbsent(kind, k -> new HashSet<>()).add(id);
            Set<String> del = deleted.get(kind);
            if (del != null) del.remove(id);
        }
    }

    private void markDeleted(ChangeKind kind, String id) {
        requireWrite();
        seq++;
        pendingKinds.add(kind);
        deleted.computeIfAbsent(kind, k -> new HashSet<>()).add(id);
        Set<String> d = dirty.get(kind);
        if (d != null) d.remove(id);
    }

    public long seq() { return seq; }

    // ---------------------------------------------------------------- endpoints

    /** Records one observation of an endpoint. Returns the endpoint (created if new). */
    public Endpoint observe(HttpRecord rec, Origin origin, String template, Operation op, ResourceKind kind,
                            List<ParamObservation> params, Set<String> responseFields) {
        requireWrite();
        String id = Endpoint.idFor(origin, rec.request.method(), template, op);
        Endpoint e = endpoints.computeIfAbsent(id, k -> new Endpoint(k, origin, rec.request.method(), template, op));
        long t = rec.time().toEpochMilli();
        e.count++;
        e.observeTime(t);
        e.observeStatus(rec.status());
        if (rec.tool != null && rec.provenance == Provenance.LIVE) e.tools.add(rec.tool);
        e.provenance.add(rec.provenance);
        EvidenceLevel lvl = rec.status() != null ? EvidenceLevel.CONFIRMED : EvidenceLevel.REQUEST_ONLY;
        e.evidence = e.evidence.max(lvl);
        if (kind != ResourceKind.OTHER || e.resourceKind == null) e.resourceKind = kind;
        if (rec.response() != null && rec.response().contentType() != null && e.contentTypes.size() < 10) {
            e.contentTypes.add(rec.response().contentType().split(";")[0].strip().toLowerCase(java.util.Locale.ROOT));
        }
        e.addExample(io.attacksurfacemapper.domain.Redaction.target(rec.request.target()));
        e.observeParams(params, t);
        if (responseFields != null) e.addResponseFields(responseFields);
        if (rec.session != null) e.sessions.add(rec.session);
        if (rec.roleId != null && rec.status() != null) e.observeRole(rec.roleId, rec.status(), LoginHeuristic.looksLikeLogin(rec));
        else if (rec.roleId != null) e.roles.add(rec.roleId);
        e.addRecord(rec.id());
        e.observeDuration(rec.durationMs(), rec.durationSource());
        e.changedSeq = seq + 1;
        rec.endpointId(id);
        touch(ChangeKind.ENDPOINTS, id);
        return e;
    }

    /** Updates status statistics when a pending request's response (or timeout) is resolved later. */
    public void resolveResponse(HttpRecord rec, Set<String> responseFields, ResourceKind kind) {
        requireWrite();
        Endpoint e = rec.endpointId() == null ? null : endpoints.get(rec.endpointId());
        if (e == null) return;
        Long pending = e.statusCounts.get(Endpoint.NO_RESPONSE);
        if (pending != null) {
            if (pending <= 1) e.statusCounts.remove(Endpoint.NO_RESPONSE);
            else e.statusCounts.put(Endpoint.NO_RESPONSE, pending - 1);
        }
        e.observeStatus(rec.status());
        if (rec.roleId != null) e.observeRole(rec.roleId, rec.status(), LoginHeuristic.looksLikeLogin(rec));
        if (rec.status() != null) e.evidence = e.evidence.max(EvidenceLevel.CONFIRMED);
        if (kind != null && kind != ResourceKind.OTHER) e.resourceKind = kind;
        if (rec.response() != null && rec.response().contentType() != null && e.contentTypes.size() < 10) {
            e.contentTypes.add(rec.response().contentType().split(";")[0].strip().toLowerCase(java.util.Locale.ROOT));
        }
        if (responseFields != null) e.addResponseFields(responseFields);
        e.observeDuration(rec.durationMs(), rec.durationSource());
        e.observeTime(rec.time().toEpochMilli());
        e.changedSeq = seq + 1;
        touch(ChangeKind.ENDPOINTS, e.id);
    }

    /** Ensures an endpoint exists without counting an observation (links, redirects, specs, site-map stubs). */
    public Endpoint ensureEndpoint(Origin origin, String method, String template, Operation op, EvidenceLevel level,
                                   Provenance provenance, long time, String example, ResourceKind kind) {
        requireWrite();
        String id = Endpoint.idFor(origin, method, template, op);
        Endpoint e = endpoints.get(id);
        boolean created = e == null;
        if (created) {
            e = new Endpoint(id, origin, method, template, op);
            e.evidence = level;
            e.resourceKind = kind == null ? ResourceKind.OTHER : kind;
            endpoints.put(id, e);
        } else {
            e.evidence = e.evidence.max(level);
            if (e.resourceKind == ResourceKind.OTHER && kind != null) e.resourceKind = kind;
        }
        boolean newProv = e.provenance.add(provenance);
        if (time > 0) e.observeTime(time);
        if (example != null) e.addExample(io.attacksurfacemapper.domain.Redaction.target(example));
        if (created || newProv) {
            e.changedSeq = seq + 1;
            touch(ChangeKind.ENDPOINTS, id);
        }
        return e;
    }

    public void putEndpoint(Endpoint e) {
        requireWrite();
        endpoints.put(e.id, e);
        touch(ChangeKind.ENDPOINTS, e.id);
    }

    public void addRecordRef(String endpointId, long recordId) {
        requireWrite();
        Endpoint e = endpoints.get(endpointId);
        if (e != null) {
            e.addRecord(recordId);
            touch(ChangeKind.ENDPOINTS, endpointId);
        }
    }

    public void addRoleToEndpoint(String endpointId, String roleId) {
        requireWrite();
        Endpoint e = endpoints.get(endpointId);
        if (e != null && e.roles.add(roleId)) touch(ChangeKind.ENDPOINTS, endpointId);
    }

    /** Role attribution from a recording: counted in the role's status distribution once the response is known. */
    public void attributeRole(HttpRecord rec, String roleId) {
        requireWrite();
        Endpoint e = rec.endpointId() == null ? null : endpoints.get(rec.endpointId());
        if (e == null || roleId == null) return;
        if (rec.state() == io.attacksurfacemapper.domain.ResponseState.PENDING) e.roles.add(roleId);
        else e.observeRole(roleId, rec.status(), LoginHeuristic.looksLikeLogin(rec));
        touch(ChangeKind.ENDPOINTS, e.id);
    }

    public Endpoint endpoint(String id) { return endpoints.get(id); }
    public Collection<Endpoint> endpoints() { return endpoints.values(); }
    public int endpointCount() { return endpoints.size(); }

    // ---------------------------------------------------------------- edges

    public Edge relate(EdgeType type, String from, String to, String qualifier, Confidence confidence, long time,
                       EvidenceRef evidence, Provenance provenance) {
        requireWrite();
        String id = Edge.idFor(type, from, to, qualifier);
        Edge e = edges.get(id);
        if (e == null) {
            e = new Edge(type, from, to, qualifier, confidence);
            edges.put(id, e);
            adjacency.computeIfAbsent(from, k -> new HashSet<>()).add(id);
            adjacency.computeIfAbsent(to, k -> new HashSet<>()).add(id);
        }
        e.observe(time, evidence, provenance);
        touch(ChangeKind.EDGES, id);
        return e;
    }

    public void putEdge(Edge e) {
        requireWrite();
        edges.put(e.id, e);
        adjacency.computeIfAbsent(e.from, k -> new HashSet<>()).add(e.id);
        adjacency.computeIfAbsent(e.to, k -> new HashSet<>()).add(e.id);
        touch(ChangeKind.EDGES, e.id);
    }

    public void setEdgeState(String edgeId, Edge.State state) {
        requireWrite();
        Edge e = edges.get(edgeId);
        if (e != null) {
            e.state = state;
            touch(ChangeKind.EDGES, edgeId);
        }
    }

    public void setEdgePromoted(String edgeId, boolean promoted) {
        requireWrite();
        Edge e = edges.get(edgeId);
        if (e != null) {
            e.promoted = promoted;
            touch(ChangeKind.EDGES, edgeId);
        }
    }

    public void setEdgeNote(String edgeId, String label, String note) {
        requireWrite();
        Edge e = edges.get(edgeId);
        if (e != null) {
            e.label = label;
            e.note = note;
            touch(ChangeKind.EDGES, edgeId);
        }
    }

    public void removeEdge(String edgeId) {
        requireWrite();
        Edge e = edges.remove(edgeId);
        if (e != null) {
            Set<String> a = adjacency.get(e.from);
            if (a != null) a.remove(edgeId);
            Set<String> b = adjacency.get(e.to);
            if (b != null) b.remove(edgeId);
            markDeleted(ChangeKind.EDGES, edgeId);
        }
    }

    public Edge edge(String id) { return edges.get(id); }
    public Collection<Edge> edges() { return edges.values(); }

    public List<Edge> edgesOf(String nodeId) {
        Set<String> ids = adjacency.get(nodeId);
        if (ids == null) return List.of();
        List<Edge> out = new ArrayList<>(ids.size());
        for (String id : ids) {
            Edge e = edges.get(id);
            if (e != null) out.add(e);
        }
        return out;
    }

    // ---------------------------------------------------------------- annotations, groups, assessment

    public Annotation annotation(String nodeId) {
        Annotation a = annotations.get(nodeId);
        return a == null ? Annotation.empty(nodeId) : a;
    }

    public Collection<Annotation> annotations() { return annotations.values(); }

    public void putAnnotation(Annotation a) {
        requireWrite();
        if (a.isEmpty()) {
            if (annotations.remove(a.nodeId()) != null) markDeleted(ChangeKind.ANNOTATIONS, a.nodeId());
            return;
        }
        annotations.put(a.nodeId(), a);
        touch(ChangeKind.ANNOTATIONS, a.nodeId());
    }

    public Collection<FunctionGroup> groups() { return groups.values(); }
    public FunctionGroup group(String id) { return groups.get(id); }

    public void putGroup(FunctionGroup g) {
        requireWrite();
        groups.put(g.id, g);
        touch(ChangeKind.GROUPS, g.id);
    }

    public void removeGroup(String id) {
        requireWrite();
        if (groups.remove(id) != null) markDeleted(ChangeKind.GROUPS, id);
    }

    public Collection<Role> roles() { return roles.values(); }
    public Role role(String id) { return roles.get(id); }

    public void putRole(Role r) {
        requireWrite();
        roles.put(r.id(), r);
        touch(ChangeKind.ROLES, r.id());
    }

    public void removeRole(String id) {
        requireWrite();
        if (roles.remove(id) != null) markDeleted(ChangeKind.ROLES, id);
    }

    public List<TestCategory> categories() { return List.copyOf(categories); }

    public void setCategories(List<TestCategory> list) {
        requireWrite();
        categories.clear();
        categories.addAll(list);
        touch(ChangeKind.SETTINGS, "categories");
    }

    public Collection<TestResult> tests() { return tests.values(); }
    public TestResult test(String key) { return tests.get(key); }

    public void putTest(TestResult t) {
        requireWrite();
        tests.put(t.key(), t);
        touch(ChangeKind.TESTS, t.key());
    }

    public void removeTest(String key) {
        requireWrite();
        if (tests.remove(key) != null) markDeleted(ChangeKind.TESTS, key);
    }

    public Collection<Finding> findings() { return findings.values(); }
    public Finding finding(String id) { return findings.get(id); }

    public void putFinding(Finding f) {
        requireWrite();
        findings.put(f.id(), f);
        touch(ChangeKind.FINDINGS, f.id());
    }

    public void removeFinding(String id) {
        requireWrite();
        if (findings.remove(id) != null) markDeleted(ChangeKind.FINDINGS, id);
    }

    public Collection<io.attacksurfacemapper.assessment.AiAnalysis> analyses() { return analyses.values(); }
    public io.attacksurfacemapper.assessment.AiAnalysis analysis(String id) { return analyses.get(id); }

    public java.util.List<io.attacksurfacemapper.assessment.AiAnalysis> analysesFor(String endpointId) {
        java.util.List<io.attacksurfacemapper.assessment.AiAnalysis> out = new java.util.ArrayList<>();
        for (io.attacksurfacemapper.assessment.AiAnalysis a : analyses.values()) if (a.endpointId().equals(endpointId)) out.add(a);
        out.sort(java.util.Comparator.comparingLong(io.attacksurfacemapper.assessment.AiAnalysis::created).reversed());
        return out;
    }

    public void putAnalysis(io.attacksurfacemapper.assessment.AiAnalysis a) {
        requireWrite();
        analyses.put(a.id(), a);
        touch(ChangeKind.ANALYSES, a.id());
    }

    public void removeAnalysis(String id) {
        requireWrite();
        if (analyses.remove(id) != null) markDeleted(ChangeKind.ANALYSES, id);
    }

    /** Loads persisted AI analyses without marking them dirty (after {@link #load}). */
    public void loadAnalyses(Collection<io.attacksurfacemapper.assessment.AiAnalysis> as) {
        requireWrite();
        as.forEach(a -> analyses.put(a.id(), a));
        Set<String> d = dirty.get(ChangeKind.ANALYSES);
        if (d != null) d.clear();
    }

    public Collection<Recording> recordings() { return recordings.values(); }
    public Recording recording(String id) { return recordings.get(id); }

    public void putRecording(Recording r) {
        requireWrite();
        recordings.put(r.id, r);
        touch(ChangeKind.RECORDINGS, r.id);
    }

    public void removeRecording(String id) {
        requireWrite();
        if (recordings.remove(id) != null) markDeleted(ChangeKind.RECORDINGS, id);
    }

    public Collection<Snapshot> snapshots() { return snapshots.values(); }
    public Snapshot snapshot(String id) { return snapshots.get(id); }

    public void putSnapshot(Snapshot s) {
        requireWrite();
        snapshots.put(s.id(), s);
        touch(ChangeKind.SNAPSHOTS, s.id());
    }

    public void removeSnapshot(String id) {
        requireWrite();
        if (snapshots.remove(id) != null) markDeleted(ChangeKind.SNAPSHOTS, id);
    }

    public Map<String, LayoutPos> layout(String view) {
        Map<String, LayoutPos> m = layouts.get(view);
        return m == null ? Map.of() : Map.copyOf(m);
    }

    public Set<String> layoutViews() { return Set.copyOf(layouts.keySet()); }

    public void putLayout(String view, String nodeId, LayoutPos pos) {
        requireWrite();
        Map<String, LayoutPos> m = layouts.computeIfAbsent(view, k -> new HashMap<>());
        if (pos == null) m.remove(nodeId);
        else m.put(nodeId, pos);
        touch(ChangeKind.LAYOUT, view);
    }

    public void clearLayout(String view, boolean keepPinned) {
        requireWrite();
        Map<String, LayoutPos> m = layouts.get(view);
        if (m == null) return;
        if (keepPinned) m.values().removeIf(p -> !p.pinned());
        else m.clear();
        touch(ChangeKind.LAYOUT, view);
    }

    public String setting(String key) { return settings.get(key); }

    public void putSetting(String key, String value) {
        requireWrite();
        if (value == null) {
            if (settings.remove(key) != null) markDeleted(ChangeKind.SETTINGS, key);
        } else {
            settings.put(key, value);
            touch(ChangeKind.SETTINGS, key);
        }
    }

    public Map<String, String> settings() { return Map.copyOf(settings); }

    // ---------------------------------------------------------------- records & persistence hooks

    /** Queues a new or updated record for the persistence layer and announces it to views. */
    public void recordChanged(HttpRecord r) {
        requireWrite();
        newRecords.add(r);
        touch(ChangeKind.RECORDS, null);
    }

    /** Marks every entity dirty so the store persists all of it (used after importing into a new project). */
    public void markAllDirty() {
        requireWrite();
        endpoints.keySet().forEach(id -> touch(ChangeKind.ENDPOINTS, id));
        edges.keySet().forEach(id -> touch(ChangeKind.EDGES, id));
        annotations.keySet().forEach(id -> touch(ChangeKind.ANNOTATIONS, id));
        groups.keySet().forEach(id -> touch(ChangeKind.GROUPS, id));
        roles.keySet().forEach(id -> touch(ChangeKind.ROLES, id));
        tests.keySet().forEach(id -> touch(ChangeKind.TESTS, id));
        findings.keySet().forEach(id -> touch(ChangeKind.FINDINGS, id));
        analyses.keySet().forEach(id -> touch(ChangeKind.ANALYSES, id));
        recordings.keySet().forEach(id -> touch(ChangeKind.RECORDINGS, id));
        snapshots.keySet().forEach(id -> touch(ChangeKind.SNAPSHOTS, id));
        layouts.keySet().forEach(id -> touch(ChangeKind.LAYOUT, id));
        settings.keySet().forEach(id -> touch(ChangeKind.SETTINGS, id));
        touch(ChangeKind.SETTINGS, "categories");
    }

    public void markProjectReloaded() {
        requireWrite();
        touch(ChangeKind.PROJECT, null);
    }

    /** Snapshot of everything changed since the last drain; called by the persistence writer under write lock. */
    public Dirty drainDirty() {
        requireWrite();
        Dirty d = new Dirty(copy(dirty), copy(deleted), List.copyOf(newRecords));
        dirty.clear();
        deleted.clear();
        newRecords.clear();
        return d;
    }

    private static EnumMap<ChangeKind, Set<String>> copy(EnumMap<ChangeKind, Set<String>> src) {
        EnumMap<ChangeKind, Set<String>> out = new EnumMap<>(ChangeKind.class);
        src.forEach((k, v) -> out.put(k, Set.copyOf(v)));
        return out;
    }

    public record Dirty(Map<ChangeKind, Set<String>> changed, Map<ChangeKind, Set<String>> deleted, List<HttpRecord> records) {
        public boolean isEmpty() {
            return changed.isEmpty() && deleted.isEmpty() && records.isEmpty();
        }
    }

    /** Replaces all state (project open). Called under write lock by the store. */
    public void clearAll() {
        requireWrite();
        endpoints.clear();
        edges.clear();
        adjacency.clear();
        annotations.clear();
        groups.clear();
        roles.clear();
        categories.clear();
        tests.clear();
        findings.clear();
        analyses.clear();
        recordings.clear();
        snapshots.clear();
        layouts.clear();
        settings.clear();
        dirty.clear();
        deleted.clear();
        newRecords.clear();
        touch(ChangeKind.PROJECT, null);
    }

    /** Loads persisted state without marking it dirty. */
    public void load(Collection<Endpoint> eps, Collection<Edge> es, Collection<Annotation> anns, Collection<FunctionGroup> gs,
                     Collection<Role> rs, List<TestCategory> cats, Collection<TestResult> ts, Collection<Finding> fs,
                     Collection<Recording> recs, Collection<Snapshot> snaps, Map<String, Map<String, LayoutPos>> lay,
                     Map<String, String> sets) {
        requireWrite();
        eps.forEach(e -> endpoints.put(e.id, e));
        es.forEach(e -> {
            edges.put(e.id, e);
            adjacency.computeIfAbsent(e.from, k -> new HashSet<>()).add(e.id);
            adjacency.computeIfAbsent(e.to, k -> new HashSet<>()).add(e.id);
        });
        anns.forEach(a -> annotations.put(a.nodeId(), a));
        gs.forEach(g -> groups.put(g.id, g));
        rs.forEach(r -> roles.put(r.id(), r));
        categories.addAll(cats);
        ts.forEach(t -> tests.put(t.key(), t));
        fs.forEach(f -> findings.put(f.id(), f));
        recs.forEach(r -> recordings.put(r.id, r));
        snaps.forEach(s -> snapshots.put(s.id(), s));
        lay.forEach((k, v) -> layouts.put(k, new HashMap<>(v)));
        settings.putAll(sets);
        dirty.clear();
        deleted.clear();
        touch(ChangeKind.PROJECT, null);
        dirty.clear();
    }
}
