package io.attacksurfacemapper.export;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.attacksurfacemapper.util.Json;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/** JSON, project bundle, CSV set and HAR writers. All consume {@link ExportData} only. */
public final class DataFormats {
    private static final long ZIP_TIME = 315532800000L + 86_400_000L; // 1980-01-02: fixed for reproducible archives

    private DataFormats() {}

    // ------------------------------------------------------------------ JSON

    public static ObjectNode jsonDocument(ExportData d) {
        ObjectNode root = Json.MAPPER.createObjectNode();
        root.put("format", ExportData.FORMAT);
        root.put("schemaVersion", ExportData.SCHEMA_VERSION);
        root.put("generator", io.attacksurfacemapper.Product.NAME);
        root.put("generatedAt", java.time.Instant.ofEpochMilli(d.generatedAt()).toString());
        root.put("project", d.projectName());
        root.put("scope", d.options().scopeLabel());
        root.put("redacted", d.redacted());
        root.set("redactions", Json.MAPPER.valueToTree(d.redactions()));
        root.set("data", d.data());
        root.set("records", Json.MAPPER.valueToTree(d.records()));
        return root;
    }

    public static void json(ExportData d, OutputStream out) throws IOException {
        Json.MAPPER.writeValue(new NonClosing(out), jsonDocument(d));
    }

    // ------------------------------------------------------------------ bundle

    /** Zip with manifest (file list + SHA-256), project.json and a README describing redaction. */
    public static void bundle(ExportData d, OutputStream out) throws IOException {
        Map<String, byte[]> files = new LinkedHashMap<>();
        ByteArrayOutputStream pj = new ByteArrayOutputStream();
        json(d, pj);
        files.put("project.json", pj.toByteArray());
        files.put("README.txt", readme(d).getBytes(StandardCharsets.UTF_8));
        ObjectNode manifest = Json.MAPPER.createObjectNode();
        manifest.put("format", io.attacksurfacemapper.Product.BUNDLE_FORMAT);
        manifest.put("schemaVersion", ExportData.SCHEMA_VERSION);
        manifest.put("redacted", d.redacted());
        ArrayNode list = manifest.putArray("files");
        for (var e : files.entrySet()) {
            ObjectNode f = list.addObject();
            f.put("name", e.getKey());
            f.put("size", e.getValue().length);
            f.put("sha256", sha256(e.getValue()));
        }
        Map<String, byte[]> all = new LinkedHashMap<>();
        all.put("manifest.json", Json.MAPPER.writeValueAsBytes(manifest));
        all.putAll(files);
        zip(all, out);
    }

    private static String readme(ExportData d) {
        return io.attacksurfacemapper.Product.NAME + " project bundle\n\nProject: " + d.projectName() + "\nScope: " + d.options().scopeLabel() + "\nRedacted: "
                + (d.redacted() ? "yes (" + d.redactions() + ")" : "NO - this bundle may contain credentials, tokens and personal data")
                + "\nEvidence (HTTP messages) included: " + (d.records().isEmpty() ? "no" : d.records().size()) + "\n\n"
                + "Import it in " + io.attacksurfacemapper.Product.NAME + " with Import > File. Treat this file as confidential assessment data.\n";
    }

    static void zip(Map<String, byte[]> files, OutputStream out) throws IOException {
        ZipOutputStream z = new ZipOutputStream(new NonClosing(out));
        for (var e : files.entrySet()) {
            ZipEntry ze = new ZipEntry(e.getKey());
            ze.setTime(ZIP_TIME);
            z.putNextEntry(ze);
            z.write(e.getValue());
            z.closeEntry();
        }
        z.finish();
    }

    static String sha256(byte[] b) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    // ------------------------------------------------------------------ CSV

    public static Map<String, String> csvFiles(ExportData d) {
        Map<String, String> out = new LinkedHashMap<>();
        Map<String, String> epName = new LinkedHashMap<>();
        StringBuilder eps = new StringBuilder("id,origin,method,path,operation,kind,evidence,count,statuses,first_seen,last_seen,content_types,parameters,examples\r\n");
        for (JsonNode e : d.array("endpoints")) {
            String origin = originLabel(e.path("origin"));
            String op = e.path("operation").isMissingNode() || e.path("operation").isNull() ? "" : e.path("operation").path("label").asText(e.path("operation").path("name").asText(""));
            epName.put(e.path("id").asText(), e.path("method").asText() + " " + origin + e.path("template").asText());
            List<String> params = new ArrayList<>();
            for (JsonNode p : e.path("params")) params.add(p.path("location").asText() + ":" + p.path("name").asText());
            row(eps, e.path("id").asText(), origin, e.path("method").asText(), e.path("template").asText(), op,
                    e.path("resourceKind").asText(), e.path("evidence").asText(), e.path("count").asLong(), keys(e.path("statusCounts")),
                    iso(e.path("firstSeen").asLong()), iso(e.path("lastSeen").asLong()), join(e.path("contentTypes")), String.join(" ", params),
                    join(e.path("examples")));
        }
        out.put("endpoints.csv", eps.toString());
        StringBuilder params = new StringBuilder("endpoint_id,endpoint,location,name,seen,types,sensitive,examples\r\n");
        for (JsonNode e : d.array("endpoints")) {
            for (JsonNode p : e.path("params")) {
                row(params, e.path("id").asText(), epName.get(e.path("id").asText()), p.path("location").asText(), p.path("name").asText(),
                        p.path("seen").asLong(), join(p.path("types")), p.path("sensitive").asBoolean(),
                        p.path("sensitive").asBoolean() ? "" : join(p.path("samples")));
            }
        }
        out.put("parameters.csv", params.toString());
        StringBuilder rel = new StringBuilder("type,from,to,confidence,state,confirmed,count,heuristic,evidence\r\n");
        for (JsonNode e : d.array("edges")) {
            List<String> ev = new ArrayList<>();
            e.path("evidence").forEach(x -> ev.add(x.path("text").asText()));
            row(rel, e.path("type").asText(), epName.getOrDefault(e.path("from").asText(), e.path("from").asText()),
                    epName.getOrDefault(e.path("to").asText(), e.path("to").asText()), e.path("confidence").asText(), e.path("state").asText(),
                    e.path("promoted").asBoolean(), e.path("count").asLong(), e.path("heuristic").asBoolean(), String.join(" | ", ev));
        }
        out.put("relationships.csv", rel.toString());
        StringBuilder tests = new StringBuilder("endpoint,role,category,status,severity,note,updated\r\n");
        for (JsonNode t : d.array("tests")) {
            row(tests, epName.getOrDefault(t.path("endpointId").asText(), t.path("endpointId").asText()), t.path("roleId").asText(),
                    t.path("categoryId").asText(), t.path("status").asText(), t.path("severity").asText(""), t.path("note").asText(),
                    iso(t.path("updated").asLong()));
        }
        out.put("tests.csv", tests.toString());
        StringBuilder f = new StringBuilder("id,title,severity,verification,source,endpoints,category,description,remediation\r\n");
        for (JsonNode x : d.array("findings")) {
            List<String> linked = new ArrayList<>();
            x.path("endpointIds").forEach(i -> linked.add(epName.getOrDefault(i.asText(), i.asText())));
            row(f, x.path("id").asText(), x.path("title").asText(), x.path("severity").asText(), x.path("verification").asText(),
                    x.path("source").asText(), String.join(" | ", linked), x.path("categoryId").asText(""), x.path("description").asText(),
                    x.path("remediation").asText());
        }
        out.put("findings.csv", f.toString());
        StringBuilder sc = new StringBuilder("endpoint,signal,scenario,owasp,api_top10,checklist,evidence,steps\r\n");
        for (JsonNode x : d.array("scenarios")) {
            List<String> ev = new ArrayList<>(), st = new ArrayList<>();
            x.path("evidence").forEach(v -> ev.add(v.asText()));
            x.path("steps").forEach(v -> st.add(v.asText()));
            row(sc, epName.getOrDefault(x.path("endpointId").asText(), x.path("endpointId").asText()), x.path("signal").asText(),
                    x.path("title").asText(), x.path("owasp").asText(), x.path("api").asText(""), x.path("categoryId").asText(),
                    String.join(" | ", ev), String.join(" | ", st));
        }
        out.put("test-ideas.csv", sc.toString());
        return out;
    }

    public static void csvZip(ExportData d, OutputStream out) throws IOException {
        Map<String, byte[]> files = new LinkedHashMap<>();
        // UTF-8 BOM so spreadsheet tools detect the encoding
        csvFiles(d).forEach((k, v) -> files.put(k, ("﻿" + v).getBytes(StandardCharsets.UTF_8)));
        zip(files, out);
    }

    static String originLabel(JsonNode o) {
        if (o == null || o.isMissingNode()) return "";
        String scheme = o.path("scheme").asText("https");
        int port = o.path("port").asInt();
        boolean dflt = scheme.equals("https") && port == 443 || scheme.equals("http") && port == 80;
        return scheme + "://" + o.path("host").asText() + (dflt ? "" : ":" + port);
    }

    private static void row(StringBuilder b, Object... cells) {
        for (int i = 0; i < cells.length; i++) {
            if (i > 0) b.append(',');
            b.append(Esc.csv(cells[i]));
        }
        b.append("\r\n");
    }

    private static String keys(JsonNode n) {
        List<String> k = new ArrayList<>();
        n.fieldNames().forEachRemaining(x -> k.add(x.equals("-1") ? "no-response" : x));
        return String.join(" ", k);
    }

    private static String join(JsonNode n) {
        List<String> k = new ArrayList<>();
        n.forEach(x -> k.add(x.asText()));
        return String.join(" ", k);
    }

    private static String iso(long ms) {
        return ms <= 0 ? "" : java.time.Instant.ofEpochMilli(ms).toString();
    }

    // ------------------------------------------------------------------ HAR

    public static void har(ExportData d, OutputStream out) throws IOException {
        ObjectNode root = Json.MAPPER.createObjectNode();
        ObjectNode log = root.putObject("log");
        log.put("version", "1.2");
        log.putObject("creator").put("name", io.attacksurfacemapper.Product.NAME).put("version", "1").put("comment",
                d.redacted() ? "Redacted export: secrets replaced with [redacted]" : "Full-fidelity export: may contain credentials");
        ArrayNode entries = log.putArray("entries");
        for (ExportRecord r : d.records()) {
            ObjectNode e = entries.addObject();
            e.put("startedDateTime", java.time.Instant.ofEpochMilli(r.time).toString());
            e.put("time", r.durationMs == null ? -1 : r.durationMs);
            ObjectNode req = e.putObject("request");
            req.put("method", r.method);
            req.put("url", r.url);
            req.put("httpVersion", r.httpVersion == null ? "HTTP/1.1" : r.httpVersion);
            headers(req.putArray("headers"), r.requestHeaders);
            cookies(req.putArray("cookies"), r.header(r.requestHeaders, "Cookie"));
            ArrayNode qs = req.putArray("queryString");
            int q = r.url.indexOf('?');
            if (q >= 0) {
                for (String p : r.url.substring(q + 1).split("&")) {
                    if (p.isEmpty()) continue;
                    int eq = p.indexOf('=');
                    qs.addObject().put("name", eq < 0 ? p : p.substring(0, eq)).put("value", eq < 0 ? "" : p.substring(eq + 1));
                }
            }
            if (r.requestBody != null) {
                ObjectNode pd = req.putObject("postData");
                String ct = r.header(r.requestHeaders, "Content-Type");
                pd.put("mimeType", ct == null ? "" : ct);
                pd.put("text", r.requestBody);
                if ("base64".equals(r.requestBodyEncoding)) pd.put("comment", "base64");
            }
            req.put("headersSize", -1);
            req.put("bodySize", r.requestBodyLength);
            ObjectNode resp = e.putObject("response");
            resp.put("status", r.status == null ? 0 : r.status);
            resp.put("statusText", r.reason == null ? "" : r.reason);
            resp.put("httpVersion", r.httpVersion == null ? "HTTP/1.1" : r.httpVersion);
            headers(resp.putArray("headers"), r.responseHeaders);
            resp.putArray("cookies");
            ObjectNode content = resp.putObject("content");
            content.put("size", r.responseBodyLength);
            String rct = r.header(r.responseHeaders, "Content-Type");
            content.put("mimeType", rct == null ? "" : rct);
            if (r.responseBody != null) {
                content.put("text", r.responseBody);
                if ("base64".equals(r.responseBodyEncoding)) content.put("encoding", "base64");
            }
            String loc = r.header(r.responseHeaders, "Location");
            resp.put("redirectURL", loc == null ? "" : loc);
            resp.put("headersSize", -1);
            resp.put("bodySize", r.responseBodyLength);
            e.putObject("cache");
            e.putObject("timings").put("send", 0).put("wait", r.durationMs == null ? -1 : r.durationMs).put("receive", 0);
            if (r.note != null) e.put("comment", r.note);
        }
        Json.MAPPER.writeValue(new NonClosing(out), root);
    }

    private static void headers(ArrayNode a, List<ExportRecord.H> hs) {
        for (ExportRecord.H h : hs) a.addObject().put("name", h.name()).put("value", h.value());
    }

    private static void cookies(ArrayNode a, String header) {
        if (header == null) return;
        for (String part : header.split(";")) {
            String p = part.strip();
            int eq = p.indexOf('=');
            if (eq > 0) a.addObject().put("name", p.substring(0, eq)).put("value", p.substring(eq + 1));
        }
    }

    /** Lets Jackson and zip writers finish without closing the caller's stream. */
    static final class NonClosing extends java.io.FilterOutputStream {
        NonClosing(OutputStream out) { super(out); }
        @Override public void write(byte[] b, int off, int len) throws IOException { out.write(b, off, len); }
        @Override public void close() throws IOException { flush(); }
    }
}
