package io.attacksurfacemapper.project;

import com.fasterxml.jackson.core.type.TypeReference;
import io.attacksurfacemapper.assessment.Finding;
import io.attacksurfacemapper.assessment.Role;
import io.attacksurfacemapper.assessment.TestCategory;
import io.attacksurfacemapper.assessment.TestResult;
import io.attacksurfacemapper.capture.DedupIndex;
import io.attacksurfacemapper.domain.Header;
import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.domain.HttpWire;
import io.attacksurfacemapper.domain.Origin;
import io.attacksurfacemapper.domain.Provenance;
import io.attacksurfacemapper.domain.RequestData;
import io.attacksurfacemapper.domain.ResponseData;
import io.attacksurfacemapper.domain.ResponseState;
import io.attacksurfacemapper.domain.ToolKind;
import io.attacksurfacemapper.domain.UrlParts;
import io.attacksurfacemapper.model.Annotation;
import io.attacksurfacemapper.model.ChangeKind;
import io.attacksurfacemapper.model.Edge;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.FunctionGroup;
import io.attacksurfacemapper.model.LayoutPos;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.model.Recording;
import io.attacksurfacemapper.model.Snapshot;
import io.attacksurfacemapper.util.Bytes;
import io.attacksurfacemapper.util.Json;

import java.nio.file.Files;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * SQLite persistence for one project. Aggregates are stored as versioned JSON documents keyed by stable id;
 * raw HTTP evidence is stored gzip-compressed and bounded in the records table. All writes of one flush happen in a
 * single transaction, so a crash leaves the last committed state intact (SQLite WAL).
 */
public final class ProjectStore implements AutoCloseable {
    public static final int MAX_STORED_MESSAGE = 32 * 1024 * 1024;
    private static final Map<ChangeKind, String> TABLES = Map.of(
            ChangeKind.ENDPOINTS, "endpoints", ChangeKind.EDGES, "edges", ChangeKind.ANNOTATIONS, "annotations",
            ChangeKind.GROUPS, "groups", ChangeKind.ROLES, "roles", ChangeKind.TESTS, "tests",
            ChangeKind.FINDINGS, "findings", ChangeKind.RECORDINGS, "recordings", ChangeKind.SNAPSHOTS, "snapshots",
            ChangeKind.ANALYSES, "ai_analyses");

    private final ProjectInfo info;
    private final Connection conn;
    private final ProjectModel model;
    private boolean previousShutdownUnclean;
    private long lastFlush;

    private ProjectStore(ProjectInfo info, Connection conn, ProjectModel model) {
        this.info = info;
        this.conn = conn;
        this.model = model;
    }

    public static ProjectStore open(ProjectInfo info, ProjectModel model) throws SQLException {
        try {
            FilePermissions.privateDir(info.dir());
        } catch (java.io.IOException e) {
            throw new SQLException("Cannot create project directory " + info.dir(), e);
        }
        Connection c = SqliteSupport.open(info.database());
        FilePermissions.privateFile(info.database());
        Schema.migrate(c);
        ProjectStore s = new ProjectStore(info, c, model);
        s.previousShutdownUnclean = "false".equals(s.meta("clean_shutdown"));
        s.putMeta("clean_shutdown", "false");
        if (s.meta("created") == null) {
            s.putMeta("created", String.valueOf(info.created()));
            s.putMeta("name", info.name());
        }
        return s;
    }

    public ProjectInfo info() { return info; }
    public boolean previousShutdownUnclean() { return previousShutdownUnclean; }
    public long lastFlush() { return lastFlush; }

    public String meta(String key) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("select value from meta where key=?")) {
            ps.setString(1, key);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getString(1) : null;
            }
        }
    }

    public void putMeta(String key, String value) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("insert or replace into meta(key, value) values(?, ?)")) {
            ps.setString(1, key);
            ps.setString(2, value);
            ps.executeUpdate();
        }
    }

    // ------------------------------------------------------------------ load

    /** Loads the whole project into the (empty) model and returns the highest record id. */
    public long load(DedupIndex dedup) throws SQLException {
        List<Endpoint> eps = loadDocs("endpoints", Endpoint.class);
        List<Edge> edges = loadDocs("edges", Edge.class);
        List<Annotation> anns = loadDocs("annotations", Annotation.class);
        List<FunctionGroup> groups = loadDocs("groups", FunctionGroup.class);
        groups.sort(java.util.Comparator.comparingInt(g -> g.order));
        List<Role> roles = loadDocs("roles", Role.class);
        List<TestResult> tests = loadDocs("tests", TestResult.class);
        List<Finding> findings = loadDocs("findings", Finding.class);
        List<Recording> recs = loadDocs("recordings", Recording.class);
        List<Snapshot> snaps = loadDocs("snapshots", Snapshot.class);
        List<io.attacksurfacemapper.assessment.AiAnalysis> analyses = loadDocs("ai_analyses", io.attacksurfacemapper.assessment.AiAnalysis.class);
        snaps.sort(java.util.Comparator.comparingLong(Snapshot::created));
        Map<String, Map<String, LayoutPos>> layouts = new HashMap<>();
        Map<String, String> settings = new HashMap<>();
        try (Statement s = conn.createStatement()) {
            try (ResultSet rs = s.executeQuery("select view, data from layouts")) {
                while (rs.next()) {
                    layouts.put(rs.getString(1), Json.COMPACT.readValue(rs.getString(2), new TypeReference<Map<String, LayoutPos>>() {}));
                }
            } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
                throw new SQLException("Corrupt layout data", e);
            }
            try (ResultSet rs = s.executeQuery("select key, value from settings")) {
                while (rs.next()) settings.put(rs.getString(1), rs.getString(2));
            }
        }
        List<TestCategory> cats = List.of();
        String catJson = settings.get("categories");
        if (catJson != null) {
            try {
                cats = Json.COMPACT.readValue(catJson, new TypeReference<List<TestCategory>>() {});
            } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
                throw new SQLException("Corrupt checklist data", e);
            }
        }
        final List<TestCategory> categories = cats;
        model.write(() -> {
            model.clearAll();
            model.load(eps, edges, anns, groups, roles, categories, tests, findings, recs, snaps, layouts, settings);
            model.loadAnalyses(analyses);
            model.drainDirty();
        });
        long maxId = 0;
        try (Statement s = conn.createStatement();
             ResultSet rs = s.executeQuery("select id, ts, fingerprint, source_ref from records order by id desc limit 50000")) {
            while (rs.next()) {
                maxId = Math.max(maxId, rs.getLong(1));
                if (dedup != null) dedup.add(rs.getString(3), rs.getLong(2), rs.getString(4));
            }
        }
        try (Statement s = conn.createStatement(); ResultSet rs = s.executeQuery("select coalesce(max(id),0) from records")) {
            if (rs.next()) maxId = Math.max(maxId, rs.getLong(1));
        }
        return maxId;
    }

    private <T> List<T> loadDocs(String table, Class<T> type) throws SQLException {
        List<T> out = new ArrayList<>();
        try (Statement s = conn.createStatement(); ResultSet rs = s.executeQuery("select id, data from " + table)) {
            while (rs.next()) {
                try {
                    out.add(Json.read(rs.getString(2), type));
                } catch (IllegalArgumentException e) {
                    io.attacksurfacemapper.util.Log.error("Skipping unreadable " + table + " row " + rs.getString(1), e);
                }
            }
        }
        return out;
    }

    // ------------------------------------------------------------------ flush

    /** Writes everything changed since the last flush in one transaction. Returns number of rows written. */
    public synchronized int flush() throws SQLException {
        record Docs(Map<ChangeKind, Map<String, String>> docs, Map<String, String> layouts, Map<String, String> settings) {}
        ProjectModel.Dirty[] holder = new ProjectModel.Dirty[1];
        Docs docs = model.write(() -> {
            ProjectModel.Dirty d = model.drainDirty();
            holder[0] = d;
            Map<ChangeKind, Map<String, String>> out = new HashMap<>();
            for (var e : d.changed().entrySet()) {
                if (!TABLES.containsKey(e.getKey())) continue;
                Map<String, String> m = new HashMap<>();
                for (String id : e.getValue()) {
                    Object o = lookup(e.getKey(), id);
                    if (o != null) m.put(id, Json.write(o));
                }
                out.put(e.getKey(), m);
            }
            Map<String, String> lay = new HashMap<>();
            for (String view : d.changed().getOrDefault(ChangeKind.LAYOUT, Set.of())) lay.put(view, Json.write(model.layout(view)));
            Map<String, String> sets = new HashMap<>();
            for (String k : d.changed().getOrDefault(ChangeKind.SETTINGS, Set.of())) {
                if (k.equals("categories")) sets.put(k, Json.write(model.categories()));
                else sets.put(k, model.setting(k));
            }
            return new Docs(out, lay, sets);
        });
        ProjectModel.Dirty d = holder[0];
        if (d.isEmpty()) return 0;
        int rows = 0;
        boolean auto = conn.getAutoCommit();
        conn.setAutoCommit(false);
        try {
            for (var e : docs.docs().entrySet()) {
                String table = TABLES.get(e.getKey());
                try (PreparedStatement ps = conn.prepareStatement("insert or replace into " + table + "(id, data) values(?, ?)")) {
                    for (var doc : e.getValue().entrySet()) {
                        ps.setString(1, doc.getKey());
                        ps.setString(2, doc.getValue());
                        ps.addBatch();
                        rows++;
                    }
                    ps.executeBatch();
                }
            }
            for (var e : d.deleted().entrySet()) {
                String table = TABLES.get(e.getKey());
                if (table == null) {
                    if (e.getKey() == ChangeKind.SETTINGS) {
                        try (PreparedStatement ps = conn.prepareStatement("delete from settings where key=?")) {
                            for (String id : e.getValue()) {
                                ps.setString(1, id);
                                ps.addBatch();
                            }
                            ps.executeBatch();
                        }
                    }
                    continue;
                }
                try (PreparedStatement ps = conn.prepareStatement("delete from " + table + " where id=?")) {
                    for (String id : e.getValue()) {
                        ps.setString(1, id);
                        ps.addBatch();
                        rows++;
                    }
                    ps.executeBatch();
                }
            }
            try (PreparedStatement ps = conn.prepareStatement("insert or replace into layouts(view, data) values(?, ?)")) {
                for (var e : docs.layouts().entrySet()) {
                    ps.setString(1, e.getKey());
                    ps.setString(2, e.getValue());
                    ps.addBatch();
                    rows++;
                }
                ps.executeBatch();
            }
            try (PreparedStatement ps = conn.prepareStatement("insert or replace into settings(key, value) values(?, ?)")) {
                for (var e : docs.settings().entrySet()) {
                    ps.setString(1, e.getKey());
                    ps.setString(2, e.getValue());
                    ps.addBatch();
                    rows++;
                }
                ps.executeBatch();
            }
            rows += writeRecords(d.records());
            conn.commit();
            lastFlush = System.currentTimeMillis();
        } catch (SQLException | RuntimeException e) {
            conn.rollback();
            // re-mark as dirty so nothing is lost; the next flush retries
            model.write(() -> requeue(d));
            throw e instanceof SQLException se ? se : new SQLException("Flush failed", e);
        } finally {
            conn.setAutoCommit(auto);
        }
        return rows;
    }

    private void requeue(ProjectModel.Dirty d) {
        d.changed().forEach((kind, ids) -> {
            for (String id : ids) {
                switch (kind) {
                    case ENDPOINTS -> { Endpoint e = model.endpoint(id); if (e != null) model.putEndpoint(e); }
                    case EDGES -> { Edge e = model.edge(id); if (e != null) model.putEdge(e); }
                    case ANNOTATIONS -> model.putAnnotation(model.annotation(id));
                    case GROUPS -> { FunctionGroup g = model.group(id); if (g != null) model.putGroup(g); }
                    case ROLES -> { Role r = model.role(id); if (r != null) model.putRole(r); }
                    case TESTS -> { TestResult t = model.test(id); if (t != null) model.putTest(t); }
                    case FINDINGS -> { Finding f = model.finding(id); if (f != null) model.putFinding(f); }
                    case ANALYSES -> { var a = model.analysis(id); if (a != null) model.putAnalysis(a); }
                    case RECORDINGS -> { Recording r = model.recording(id); if (r != null) model.putRecording(r); }
                    case SNAPSHOTS -> { Snapshot s = model.snapshot(id); if (s != null) model.putSnapshot(s); }
                    case SETTINGS -> { if (id.equals("categories")) model.setCategories(model.categories()); else model.putSetting(id, model.setting(id)); }
                    default -> { }
                }
            }
        });
        for (HttpRecord r : d.records()) model.recordChanged(r);
    }

    private Object lookup(ChangeKind kind, String id) {
        return switch (kind) {
            case ENDPOINTS -> model.endpoint(id);
            case EDGES -> model.edge(id);
            case ANNOTATIONS -> model.annotation(id).isEmpty() ? null : model.annotation(id);
            case GROUPS -> model.group(id);
            case ROLES -> model.role(id);
            case TESTS -> model.test(id);
            case FINDINGS -> model.finding(id);
            case ANALYSES -> model.analysis(id);
            case RECORDINGS -> model.recording(id);
            case SNAPSHOTS -> model.snapshot(id);
            default -> null;
        };
    }

    private int writeRecords(List<HttpRecord> records) throws SQLException {
        if (records.isEmpty()) return 0;
        // the same record may be queued twice (pending, then completed): keep the latest state
        Map<Long, HttpRecord> latest = new java.util.LinkedHashMap<>();
        for (HttpRecord r : records) latest.put(r.id(), r);
        String sql = "insert or replace into records(id, endpoint_id, ts, provenance, tool, session, role, recording, method, url, status, "
                + "state, duration_ms, duration_source, req_len, resp_len, req, resp, burp_message_id, source_ref, fingerprint) "
                + "values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            for (HttpRecord r : latest.values()) {
                RequestData q = r.request;
                ResponseData p = r.response();
                int i = 1;
                ps.setLong(i++, r.id());
                ps.setString(i++, r.endpointId());
                ps.setLong(i++, q.time().toEpochMilli());
                ps.setString(i++, r.provenance.name());
                ps.setString(i++, r.tool == null ? null : r.tool.name());
                ps.setString(i++, r.session);
                ps.setString(i++, r.roleId);
                ps.setString(i++, r.recordingId());
                ps.setString(i++, q.method());
                ps.setString(i++, q.fullUrl());
                if (p == null) ps.setNull(i++, Types.INTEGER); else ps.setInt(i++, p.status());
                ps.setString(i++, r.state().name());
                if (r.durationMs() == null) ps.setNull(i++, Types.INTEGER); else ps.setLong(i++, r.durationMs());
                ps.setString(i++, r.durationSource());
                ps.setLong(i++, q.bodyLength());
                if (p == null) ps.setNull(i++, Types.INTEGER); else ps.setLong(i++, p.bodyLength());
                ps.setBytes(i++, Bytes.gzip(HttpWire.toBytes(q)));
                ps.setBytes(i++, p == null ? null : Bytes.gzip(HttpWire.toBytes(p)));
                if (r.burpMessageId == null) ps.setNull(i++, Types.INTEGER); else ps.setInt(i++, r.burpMessageId);
                ps.setString(i++, r.sourceRef);
                ps.setString(i++, r.state() == ResponseState.PENDING ? null : r.fingerprint());
                ps.addBatch();
            }
            ps.executeBatch();
        }
        return latest.size();
    }

    // ------------------------------------------------------------------ records

    public record RecordRow(long id, String endpointId, long time, Provenance provenance, ToolKind tool, String session,
                            String role, String recording, String method, String url, Integer status, ResponseState state,
                            Long durationMs, String durationSource, long requestLength, Long responseLength,
                            boolean hasRequestBody, boolean hasResponse) {}

    public synchronized List<RecordRow> records(String endpointId, int limit) throws SQLException {
        String sql = "select id, endpoint_id, ts, provenance, tool, session, role, recording, method, url, status, state, duration_ms, "
                + "duration_source, req_len, resp_len, req is not null, resp is not null from records "
                + (endpointId == null ? "" : "where endpoint_id=? ") + "order by ts desc, id desc limit ?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            int i = 1;
            if (endpointId != null) ps.setString(i++, endpointId);
            ps.setInt(i, limit);
            List<RecordRow> out = new ArrayList<>();
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) out.add(row(rs));
            }
            return out;
        }
    }

    /** Metadata of every stored exchange captured by one workflow recording, keyed by record id. */
    public synchronized Map<Long, RecordRow> recordsOfRecording(String recordingId) throws SQLException {
        String sql = "select id, endpoint_id, ts, provenance, tool, session, role, recording, method, url, status, state, duration_ms, "
                + "duration_source, req_len, resp_len, req is not null, resp is not null from records where recording=? order by ts, id";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, recordingId);
            Map<Long, RecordRow> out = new java.util.LinkedHashMap<>();
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    RecordRow r = row(rs);
                    out.put(r.id(), r);
                }
            }
            return out;
        }
    }

    private static RecordRow row(ResultSet rs) throws SQLException {
        int st = rs.getInt(11);
        Integer status = rs.wasNull() ? null : st;
        long d = rs.getLong(13);
        Long dur = rs.wasNull() ? null : d;
        long rl = rs.getLong(16);
        Long respLen = rs.wasNull() ? null : rl;
        String tool = rs.getString(5);
        return new RecordRow(rs.getLong(1), rs.getString(2), rs.getLong(3), Provenance.parse(rs.getString(4)),
                tool == null ? null : ToolKind.valueOf(tool), rs.getString(6), rs.getString(7), rs.getString(8), rs.getString(9),
                rs.getString(10), status, ResponseState.valueOf(rs.getString(12)), dur, rs.getString(14), rs.getLong(15), respLen,
                rs.getBoolean(17), rs.getBoolean(18));
    }

    /** Loads a full stored record (bounded evidence) or null when it does not exist. */
    public synchronized HttpRecord loadRecord(long id) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("select id, endpoint_id, ts, provenance, tool, session, role, recording, method, "
                + "url, status, state, duration_ms, duration_source, req_len, resp_len, req, resp, burp_message_id, source_ref from records where id=?")) {
            ps.setLong(1, id);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return null;
                UrlParts.Absolute abs = UrlParts.parseAbsolute(rs.getString(10));
                Origin origin = abs == null ? Origin.of("http", "unknown", 80) : abs.origin();
                Instant t = Instant.ofEpochMilli(rs.getLong(3));
                byte[] req = Bytes.gunzip(rs.getBytes(17), MAX_STORED_MESSAGE);
                byte[] resp = Bytes.gunzip(rs.getBytes(18), MAX_STORED_MESSAGE);
                RequestData rq = req == null
                        ? new RequestData(origin, rs.getString(9), abs == null ? "/" : abs.parts().target(), "HTTP/1.1", List.<Header>of(), null, rs.getLong(15), t)
                        : HttpWire.request(origin, req, MAX_STORED_MESSAGE, t, rs.getLong(15));
                long rl = rs.getLong(16);
                ResponseData rp = resp == null ? null : HttpWire.response(resp, MAX_STORED_MESSAGE, t, rs.wasNull() ? -1 : rl);
                String tool = rs.getString(5);
                int mid = rs.getInt(19);
                Integer msgId = rs.wasNull() ? null : mid;
                HttpRecord r = new HttpRecord(Provenance.parse(rs.getString(4)), tool == null ? null : ToolKind.valueOf(tool), rq, rp,
                        ResponseState.valueOf(rs.getString(12)), msgId, rs.getString(20), rs.getString(6), rs.getString(7));
                r.assignId(rs.getLong(1));
                r.endpointId(rs.getString(2));
                r.recordingId(rs.getString(8));
                long d = rs.getLong(13);
                if (!rs.wasNull()) r.duration(d, rs.getString(14));
                return r;
            }
        }
    }

    public synchronized long recordCount() throws SQLException {
        try (Statement s = conn.createStatement(); ResultSet rs = s.executeQuery("select count(*) from records")) {
            return rs.next() ? rs.getLong(1) : 0;
        }
    }

    // ------------------------------------------------------------------ retention & storage

    /** Records whose bodies a prune would strip: not the first observation, not among the newest N, still holding a body. */
    private static final String PRUNABLE = "select id from (select id, "
            + "row_number() over (partition by endpoint_id order by ts desc, id desc) as rn, "
            + "row_number() over (partition by endpoint_id order by ts asc, id asc) as fn from records where req is not null or resp is not null) "
            + "where rn > ? and fn > 1";

    /** How many records {@link #pruneEvidence(int)} would strip, without changing anything. */
    public synchronized int countPrunable(int keepPerEndpoint) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("select count(*) from (" + PRUNABLE + ")")) {
            ps.setInt(1, Math.max(1, keepPerEndpoint));
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getInt(1) : 0;
            }
        }
    }

    public record StorageStats(long records, long recordsWithBodies, long bytes) {}

    public synchronized StorageStats storageStats() throws SQLException {
        try (Statement st = conn.createStatement(); ResultSet rs = st.executeQuery(
                "select count(*), sum(case when req is not null or resp is not null then 1 else 0 end) from records")) {
            rs.next();
            return new StorageStats(rs.getLong(1), rs.getLong(2), databaseBytes());
        }
    }

    /**
     * Keeps full evidence for the first and newest {@code keepPerEndpoint} records of each endpoint and strips bodies
     * from older repeats (metadata rows remain). Returns the number of records stripped.
     */
    public synchronized int pruneEvidence(int keepPerEndpoint) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("update records set req = null, resp = null where id in (" + PRUNABLE + ")")) {
            ps.setInt(1, Math.max(1, keepPerEndpoint));
            return ps.executeUpdate();
        }
    }

    public long databaseBytes() {
        long total = 0;
        for (String suffix : new String[]{"", "-wal", "-shm"}) {
            try {
                total += Files.size(info.dir().resolve("project.db" + suffix));
            } catch (java.io.IOException ignored) {
                // file may not exist
            }
        }
        return total;
    }

    public synchronized void vacuum() throws SQLException {
        try (Statement s = conn.createStatement()) {
            s.execute("pragma wal_checkpoint(TRUNCATE)");
            s.execute("vacuum");
        }
    }

    /** Consistent online backup into a new file (SQLite VACUUM INTO). */
    public synchronized void backupTo(java.nio.file.Path target) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("vacuum into ?")) {
            ps.setString(1, target.toAbsolutePath().toString());
            ps.execute();
        }
        FilePermissions.privateFile(target);
    }

    @Override
    public synchronized void close() throws SQLException {
        try {
            flush();
            putMeta("clean_shutdown", "true");
            try (Statement s = conn.createStatement()) {
                s.execute("pragma wal_checkpoint(TRUNCATE)");
            }
        } finally {
            conn.close();
        }
    }
}
