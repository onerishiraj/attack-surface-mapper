package io.surfaceatlas.imports;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import io.surfaceatlas.app.AtlasApp;
import io.surfaceatlas.assessment.Finding;
import io.surfaceatlas.assessment.Role;
import io.surfaceatlas.assessment.TestCategory;
import io.surfaceatlas.assessment.TestResult;
import io.surfaceatlas.domain.Header;
import io.surfaceatlas.domain.HttpRecord;
import io.surfaceatlas.domain.Origin;
import io.surfaceatlas.domain.Provenance;
import io.surfaceatlas.domain.RequestData;
import io.surfaceatlas.domain.ResponseData;
import io.surfaceatlas.domain.ResponseState;
import io.surfaceatlas.domain.ToolKind;
import io.surfaceatlas.domain.UrlParts;
import io.surfaceatlas.export.ExportData;
import io.surfaceatlas.export.ExportRecord;
import io.surfaceatlas.model.Annotation;
import io.surfaceatlas.model.Edge;
import io.surfaceatlas.model.Endpoint;
import io.surfaceatlas.model.FunctionGroup;
import io.surfaceatlas.model.LayoutPos;
import io.surfaceatlas.model.ProjectModel;
import io.surfaceatlas.model.Recording;
import io.surfaceatlas.model.Snapshot;
import io.surfaceatlas.project.ProjectInfo;
import io.surfaceatlas.util.Json;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Imports a Surface Atlas – Attack Surface Mapper JSON export or bundle into a NEW project (never merged into the open one), so the result is
 * exactly what was exported. Bundles are verified against their manifest checksums; newer schema versions are refused.
 */
public final class AtlasImport {
    private AtlasImport() {}

    public static JsonNode readDocument(Path file) throws IOException {
        byte[] head;
        try (InputStream in = Files.newInputStream(file)) {
            head = in.readNBytes(4);
        }
        boolean zip = head.length >= 4 && head[0] == 'P' && head[1] == 'K';
        if (!zip) {
            FileImporters.checkSize(file, ImportLimits.MAX_ZIP_ENTRY);
            return parse(Files.readAllBytes(file));
        }
        Map<String, byte[]> files;
        try (InputStream in = Files.newInputStream(file)) {
            files = SafeZip.read(in, Files.size(file), Set.of("manifest.json", "project.json"));
        }
        return fromBundle(files);
    }

    public static JsonNode fromBundle(Map<String, byte[]> files) throws IOException {
        byte[] manifestBytes = files.get("manifest.json"), project = files.get("project.json");
        if (manifestBytes == null || project == null) throw new IOException("Not a " + io.surfaceatlas.Product.NAME + " bundle (manifest.json or project.json missing)");
        JsonNode manifest = parse(manifestBytes);
        if (!io.surfaceatlas.Product.IMPORTABLE_BUNDLE_FORMATS.contains(manifest.path("format").asText())) throw new IOException("Not a " + io.surfaceatlas.Product.NAME + " bundle");
        for (JsonNode f : manifest.path("files")) {
            if (f.path("name").asText().equals("project.json") && !f.path("sha256").asText().equalsIgnoreCase(sha256(project))) {
                throw new IOException("project.json does not match the bundle manifest checksum (file damaged or modified)");
            }
        }
        return parse(project);
    }

    private static JsonNode parse(byte[] b) throws IOException {
        try {
            return Json.MAPPER.readTree(b);
        } catch (Exception e) {
            throw new IOException("Invalid JSON: " + e.getMessage(), e);
        }
    }

    private static String sha256(byte[] b) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** Validates the document and creates a new project holding its content. Returns the new project. */
    public static ProjectInfo intoNewProject(AtlasApp app, JsonNode root, String projectName) throws Exception {
        if (!io.surfaceatlas.Product.IMPORTABLE_EXPORT_FORMATS.contains(root.path("format").asText())) throw new IOException("Not a " + io.surfaceatlas.Product.NAME + " export");
        int version = root.path("schemaVersion").asInt(0);
        if (version < 1 || version > ExportData.SCHEMA_VERSION) {
            throw new IOException("This export uses schema version " + version + "; this " + io.surfaceatlas.Product.NAME + " reads version " + ExportData.SCHEMA_VERSION
                    + ". Update " + io.surfaceatlas.Product.NAME + " to import it.");
        }
        JsonNode d = root.path("data");
        List<Endpoint> eps = list(d, "endpoints", Endpoint.class);
        List<Edge> edges = list(d, "edges", Edge.class);
        List<Annotation> anns = list(d, "annotations", Annotation.class);
        List<FunctionGroup> groups = list(d, "groups", FunctionGroup.class);
        List<Role> roles = list(d, "roles", Role.class);
        List<TestResult> tests = list(d, "tests", TestResult.class);
        List<Finding> findings = list(d, "findings", Finding.class);
        List<io.surfaceatlas.assessment.AiAnalysis> analyses = list(d, "analyses", io.surfaceatlas.assessment.AiAnalysis.class);
        List<Recording> recs = list(d, "recordings", Recording.class);
        List<Snapshot> snaps = list(d, "snapshots", Snapshot.class);
        List<TestCategory> cats = d.has("categories") ? Json.COMPACT.convertValue(d.get("categories"), new TypeReference<List<TestCategory>>() {}) : List.of();
        Map<String, Map<String, LayoutPos>> layouts = d.has("layouts")
                ? Json.COMPACT.convertValue(d.get("layouts"), new TypeReference<Map<String, Map<String, LayoutPos>>>() {}) : Map.of();
        Map<String, String> settings = new HashMap<>();
        d.path("settings").fieldNames().forEachRemaining(k -> settings.put(k, d.path("settings").path(k).asText()));
        List<HttpRecord> records = new ArrayList<>();
        for (JsonNode r : root.path("records")) records.add(toRecord(Json.COMPACT.treeToValue(r, ExportRecord.class)));

        String name = projectName == null || projectName.isBlank() ? root.path("project").asText("Imported project") + " (imported)" : projectName;
        ProjectInfo info = app.projects().create(name);
        app.open(info);
        ProjectModel m = app.model();
        m.write(() -> {
            m.clearAll();
            m.load(eps, edges, anns, groups, roles, cats, tests, findings, recs, snaps, layouts, settings);
            m.loadAnalyses(analyses);
            m.markAllDirty();
            for (HttpRecord r : records) m.recordChanged(r);
            return null;
        });
        long maxId = records.stream().mapToLong(HttpRecord::id).max().orElse(0);
        if (app.ingestor().recordIds().get() < maxId) app.ingestor().recordIds().set(maxId);
        for (HttpRecord r : records) app.dedup().add(r.fingerprint(), r.time().toEpochMilli(), r.sourceRef);
        app.saveNow();
        return info;
    }

    private static <T> List<T> list(JsonNode d, String field, Class<T> type) throws IOException {
        List<T> out = new ArrayList<>();
        for (JsonNode n : d.path(field)) out.add(Json.COMPACT.treeToValue(n, type));
        return out;
    }

    static HttpRecord toRecord(ExportRecord x) {
        UrlParts.Absolute abs = UrlParts.parseAbsolute(x.url);
        Origin origin = abs == null ? Origin.of("http", "unknown", 80) : abs.origin();
        Instant t = Instant.ofEpochMilli(x.time);
        List<Header> rh = x.requestHeaders.stream().map(h -> new Header(h.name(), h.value())).toList();
        RequestData req = new RequestData(origin, x.method, abs == null ? "/" : abs.parts().target(), x.httpVersion, rh,
                body(x.requestBody, x.requestBodyEncoding), x.requestBodyLength, t);
        ResponseData resp = x.status == null ? null : new ResponseData(x.status, x.reason == null ? "" : x.reason,
                x.responseHeaders.stream().map(h -> new Header(h.name(), h.value())).toList(), body(x.responseBody, x.responseBodyEncoding),
                x.responseBodyLength, t);
        ResponseState st = x.state == null ? (resp == null ? ResponseState.NO_RESPONSE : ResponseState.RECEIVED) : ResponseState.valueOf(x.state);
        HttpRecord r = new HttpRecord(x.provenance == null ? Provenance.ATLAS_IMPORT : Provenance.valueOf(x.provenance),
                x.tool == null ? null : ToolKind.valueOf(x.tool), req, resp, st, null, "surface-atlas:" + x.id, x.session, x.role);
        r.assignId(x.id);
        r.endpointId(x.endpointId);
        r.recordingId(x.recording);
        if (x.durationMs != null) r.duration(x.durationMs, "imported");
        return r;
    }

    private static byte[] body(String text, String enc) {
        if (text == null) return null;
        return "base64".equals(enc) ? Base64.getDecoder().decode(text) : text.getBytes(StandardCharsets.UTF_8);
    }

    static InputStream stream(byte[] b) {
        return new ByteArrayInputStream(b);
    }
}
