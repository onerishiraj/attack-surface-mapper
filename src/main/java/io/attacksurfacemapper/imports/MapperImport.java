package io.attacksurfacemapper.imports;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.assessment.Finding;
import io.attacksurfacemapper.assessment.Role;
import io.attacksurfacemapper.assessment.TestCategory;
import io.attacksurfacemapper.assessment.TestResult;
import io.attacksurfacemapper.domain.Header;
import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.domain.Origin;
import io.attacksurfacemapper.domain.Provenance;
import io.attacksurfacemapper.domain.RequestData;
import io.attacksurfacemapper.domain.ResponseData;
import io.attacksurfacemapper.domain.ResponseState;
import io.attacksurfacemapper.domain.ToolKind;
import io.attacksurfacemapper.domain.UrlParts;
import io.attacksurfacemapper.export.ExportData;
import io.attacksurfacemapper.export.ExportRecord;
import io.attacksurfacemapper.model.Annotation;
import io.attacksurfacemapper.model.Edge;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.FunctionGroup;
import io.attacksurfacemapper.model.LayoutPos;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.model.Recording;
import io.attacksurfacemapper.model.Snapshot;
import io.attacksurfacemapper.project.ProjectInfo;
import io.attacksurfacemapper.util.Json;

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
 * Imports an Attack Surface Mapper JSON export or bundle into a NEW project (never merged into the open one), so the result is
 * exactly what was exported. Bundles are verified against their manifest checksums; newer schema versions are refused.
 */
public final class MapperImport {
    private MapperImport() {}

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
        if (manifestBytes == null || project == null) throw new IOException("Not a bundle exported by " + io.attacksurfacemapper.Product.NAME + " (manifest.json or project.json missing)");
        JsonNode manifest = parse(manifestBytes);
        if (!io.attacksurfacemapper.Product.IMPORTABLE_BUNDLE_FORMATS.contains(manifest.path("format").asText())) throw new IOException("Not a bundle exported by " + io.attacksurfacemapper.Product.NAME);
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
    public static ProjectInfo intoNewProject(MapperApp app, JsonNode root, String projectName) throws Exception {
        if (!io.attacksurfacemapper.Product.IMPORTABLE_EXPORT_FORMATS.contains(root.path("format").asText())) throw new IOException("Not a file exported by " + io.attacksurfacemapper.Product.NAME);
        int version = root.path("schemaVersion").asInt(0);
        if (version < 1 || version > ExportData.SCHEMA_VERSION) {
            throw new IOException("This export uses schema version " + version + "; this " + io.attacksurfacemapper.Product.NAME + " reads version " + ExportData.SCHEMA_VERSION
                    + ". Update " + io.attacksurfacemapper.Product.NAME + " to import it.");
        }
        JsonNode d = root.path("data");
        List<Endpoint> eps = list(d, "endpoints", Endpoint.class);
        List<Edge> edges = list(d, "edges", Edge.class);
        List<Annotation> anns = list(d, "annotations", Annotation.class);
        List<FunctionGroup> groups = list(d, "groups", FunctionGroup.class);
        List<Role> roles = list(d, "roles", Role.class);
        List<TestResult> tests = list(d, "tests", TestResult.class);
        List<Finding> findings = list(d, "findings", Finding.class);
        List<io.attacksurfacemapper.assessment.AiAnalysis> analyses = list(d, "analyses", io.attacksurfacemapper.assessment.AiAnalysis.class);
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
        HttpRecord r = new HttpRecord(x.provenance == null ? Provenance.MAPPER_IMPORT : Provenance.parse(x.provenance),
                x.tool == null ? null : ToolKind.valueOf(x.tool), req, resp, st, null, "attack-surface-mapper:" + x.id, x.session, x.role);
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
