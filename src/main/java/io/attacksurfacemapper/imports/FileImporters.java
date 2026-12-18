package io.attacksurfacemapper.imports;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import io.attacksurfacemapper.capture.RecordImporter;
import io.attacksurfacemapper.domain.EvidenceLevel;
import io.attacksurfacemapper.domain.Header;
import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.domain.HttpWire;
import io.attacksurfacemapper.domain.Origin;
import io.attacksurfacemapper.domain.Provenance;
import io.attacksurfacemapper.domain.RequestData;
import io.attacksurfacemapper.domain.ResponseData;
import io.attacksurfacemapper.domain.ResponseState;
import io.attacksurfacemapper.domain.UrlParts;
import io.attacksurfacemapper.util.Json;
import io.attacksurfacemapper.util.SafeXml;
import org.yaml.snakeyaml.LoaderOptions;

import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamReader;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.function.BooleanSupplier;

/**
 * Importers for third-party files. Every item goes through {@link RecordImporter} (scope, de-duplication, resource
 * policy) or is declared as a reference; nothing is ever fetched from the network (remote $refs, sitemap indexes
 * and URLs are recorded, never requested).
 */
public final class FileImporters {
    public enum Format { HAR, BURP_XML, SITEMAP_XML, URL_LIST, CSV, OPENAPI, MAPPER }

    private static final List<String> HTTP_METHODS = List.of("get", "put", "post", "delete", "options", "head", "patch", "trace");

    private FileImporters() {}

    /** Guesses the format from the name and the first bytes. Returns null when unknown. */
    public static Format detect(Path file) throws IOException {
        String n = file.getFileName().toString().toLowerCase(Locale.ROOT);
        byte[] head;
        try (InputStream in = Files.newInputStream(file)) {
            head = in.readNBytes(4096);
        }
        String h = new String(head, StandardCharsets.UTF_8).stripLeading();
        if (n.endsWith(".zip") || n.endsWith(io.attacksurfacemapper.Product.BUNDLE_EXTENSION)) return Format.MAPPER;
        if (n.endsWith(".har")) return Format.HAR;
        if (h.startsWith("{") && io.attacksurfacemapper.Product.IMPORTABLE_EXPORT_FORMATS.stream().anyMatch(f -> h.contains("\"" + f + "\""))) return Format.MAPPER;
        if (h.startsWith("{") && h.contains("\"log\"")) return Format.HAR;
        if (h.contains("<items") && h.contains("burpVersion")) return Format.BURP_XML;
        if (h.contains("<urlset") || h.contains("<sitemapindex")) return Format.SITEMAP_XML;
        if (h.contains("\"openapi\"") || h.contains("\"swagger\"") || h.matches("(?s)^(openapi|swagger)\\s*:.*")
                || n.endsWith(".yaml") || n.endsWith(".yml")) return Format.OPENAPI;
        if (n.endsWith(".csv")) return Format.CSV;
        if (n.endsWith(".txt") || h.startsWith("http://") || h.startsWith("https://")) return Format.URL_LIST;
        if (n.endsWith(".xml")) return h.contains("<item>") ? Format.BURP_XML : Format.SITEMAP_XML;
        if (n.endsWith(".json")) return Format.OPENAPI;
        return null;
    }

    static void checkSize(Path file, long max) throws IOException {
        long size = Files.size(file);
        if (size > max) throw new IOException("File is too large to import (" + size / (1024 * 1024) + " MB; limit " + max / (1024 * 1024) + " MB)");
    }

    static String sourcePrefix(String kind, Path file) throws IOException {
        // file identity for de-duplication: name + size + mtime (no full-file hash pass)
        return kind + ":" + file.getFileName() + ":" + Files.size(file) + ":" + Files.getLastModifiedTime(file).toMillis() + "#";
    }

    // ------------------------------------------------------------------ HAR

    public static ImportResult har(Path file, RecordImporter imp, int maxBody, BooleanSupplier cancelled) throws IOException {
        checkSize(file, ImportLimits.MAX_STREAMED_FILE);
        ImportResult res = new ImportResult("HAR");
        String src = sourcePrefix("har", file);
        try (InputStream in = Files.newInputStream(file); JsonParser p = Json.MAPPER.getFactory().createParser(in)) {
            if (!seekEntries(p)) throw new IOException("Not a HAR file (no log.entries array)");
            int i = 0;
            while (p.nextToken() == JsonToken.START_OBJECT) {
                if (cancelled.getAsBoolean()) {
                    res.warn("Cancelled after " + i + " entries");
                    break;
                }
                JsonNode e = Json.MAPPER.readTree(p);
                i++;
                res.items++;
                if (i > ImportLimits.MAX_ENTRIES) {
                    res.warn("Stopped at " + ImportLimits.MAX_ENTRIES + " entries");
                    break;
                }
                try {
                    HttpRecord r = harEntry(e, maxBody, src + i);
                    if (r == null) res.warn("Entry " + i + ": unsupported or missing URL, skipped");
                    else imp.add(r);
                } catch (RuntimeException ex) {
                    res.warn("Entry " + i + ": " + ex.getMessage());
                }
            }
        }
        res.counts.putAll(imp.finish());
        return res;
    }

    private static boolean seekEntries(JsonParser p) throws IOException {
        if (p.nextToken() != JsonToken.START_OBJECT) return false;
        int depth = 1;
        boolean inLog = false;
        while (depth > 0) {
            JsonToken t = p.nextToken();
            if (t == null) return false;
            if (t == JsonToken.FIELD_NAME) {
                String n = p.currentName();
                if (depth == 1 && n.equals("log")) {
                    inLog = true;
                    continue;
                }
                if (inLog && depth == 2 && n.equals("entries")) return p.nextToken() == JsonToken.START_ARRAY;
                if (!(depth == 1 && n.equals("log"))) {
                    JsonToken v = p.nextToken();
                    if (v == JsonToken.START_OBJECT || v == JsonToken.START_ARRAY) p.skipChildren();
                }
            } else if (t == JsonToken.START_OBJECT) {
                depth++;
            } else if (t == JsonToken.END_OBJECT) {
                depth--;
                if (depth == 1) inLog = false;
            }
        }
        return false;
    }

    static HttpRecord harEntry(JsonNode e, int maxBody, String sourceRef) {
        JsonNode rq = e.path("request");
        UrlParts.Absolute abs = UrlParts.parseAbsolute(rq.path("url").asText(""));
        if (abs == null) return null;
        Instant t = parseTime(e.path("startedDateTime").asText(null));
        List<Header> reqHeaders = harHeaders(rq.path("headers"));
        byte[] reqBody = null;
        JsonNode pd = rq.path("postData");
        if (pd.has("text")) reqBody = pd.path("text").asText().getBytes(StandardCharsets.UTF_8);
        else if (pd.has("params")) {
            StringBuilder b = new StringBuilder();
            for (JsonNode x : pd.path("params")) b.append(b.length() > 0 ? "&" : "").append(x.path("name").asText()).append('=').append(x.path("value").asText());
            reqBody = b.toString().getBytes(StandardCharsets.UTF_8);
        }
        long reqLen = reqBody == null ? 0 : reqBody.length;
        RequestData req = new RequestData(abs.origin(), rq.path("method").asText("GET"), abs.parts().target(), rq.path("httpVersion").asText("HTTP/1.1"),
                reqHeaders, cap(reqBody, maxBody), reqLen, t);
        JsonNode rs = e.path("response");
        int status = rs.path("status").asInt(0);
        ResponseData resp = null;
        if (status > 0) {
            JsonNode c = rs.path("content");
            byte[] body = null;
            if (c.has("text")) {
                String text = c.path("text").asText();
                body = "base64".equalsIgnoreCase(c.path("encoding").asText()) ? decode64(text) : text.getBytes(StandardCharsets.UTF_8);
            }
            long len = body != null ? body.length : Math.max(0, c.path("size").asLong(0));
            resp = new ResponseData(status, rs.path("statusText").asText(""), harHeaders(rs.path("headers")), cap(body, maxBody), len, t);
        }
        HttpRecord r = new HttpRecord(Provenance.FILE_HAR, null, req, resp, resp == null ? ResponseState.NO_RESPONSE : ResponseState.RECEIVED,
                null, sourceRef, null, null);
        double ms = e.path("time").asDouble(-1);
        if (ms >= 0) r.duration((long) ms, "HAR time");
        return r;
    }

    private static List<Header> harHeaders(JsonNode a) {
        List<Header> out = new ArrayList<>();
        for (JsonNode h : a) {
            String n = h.path("name").asText("");
            if (!n.isEmpty() && !n.startsWith(":")) out.add(new Header(n, h.path("value").asText("")));
        }
        return out;
    }

    private static byte[] cap(byte[] b, int max) {
        if (b == null || b.length <= max) return b;
        return java.util.Arrays.copyOf(b, max);
    }

    private static byte[] decode64(String s) {
        try {
            return Base64.getMimeDecoder().decode(s);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    static Instant parseTime(String s) {
        if (s == null || s.isEmpty()) return Instant.now();
        try {
            return OffsetDateTime.parse(s).toInstant();
        } catch (Exception e) {
            try {
                return Instant.parse(s);
            } catch (Exception e2) {
                return Instant.now();
            }
        }
    }

    // ------------------------------------------------------------------ Burp XML ("Save items")

    /**
     * Burp's saved-items XML carries an inline DOCTYPE. The StAX reader has DTD support disabled, so the declaration
     * is skipped and no entity (internal or external) is ever expanded.
     */
    public static ImportResult burpXml(Path file, RecordImporter imp, int maxBody, BooleanSupplier cancelled) throws Exception {
        checkSize(file, ImportLimits.MAX_STREAMED_FILE);
        ImportResult res = new ImportResult("Burp XML");
        String src = sourcePrefix("burpxml", file);
        try (InputStream in = Files.newInputStream(file)) {
            XMLStreamReader x = SafeXml.streamFactory().createXMLStreamReader(in);
            try {
                java.util.Map<String, String> item = null;
                java.util.Map<String, String> attrs = new java.util.HashMap<>();
                String field = null;
                StringBuilder text = new StringBuilder();
                int i = 0;
                while (x.hasNext()) {
                    int ev = x.next();
                    if (ev == XMLStreamConstants.START_ELEMENT) {
                        String n = x.getLocalName();
                        if (n.equals("item")) {
                            item = new java.util.HashMap<>();
                            attrs.clear();
                        } else if (item != null) {
                            field = n;
                            text.setLength(0);
                            for (int a = 0; a < x.getAttributeCount(); a++) attrs.put(n + "@" + x.getAttributeLocalName(a), x.getAttributeValue(a));
                        }
                    } else if (ev == XMLStreamConstants.CHARACTERS || ev == XMLStreamConstants.CDATA) {
                        if (field != null) {
                            if (text.length() + x.getTextLength() > 400L * 1024 * 1024) throw new IOException("Item too large");
                            text.append(x.getText());
                        }
                    } else if (ev == XMLStreamConstants.END_ELEMENT) {
                        String n = x.getLocalName();
                        if (n.equals("item") && item != null) {
                            i++;
                            res.items++;
                            if (cancelled.getAsBoolean()) {
                                res.warn("Cancelled after " + i + " items");
                                break;
                            }
                            try {
                                HttpRecord r = burpItem(item, attrs, maxBody, src + i);
                                if (r == null) res.warn("Item " + i + ": missing URL or request, skipped");
                                else imp.add(r);
                            } catch (RuntimeException ex) {
                                res.warn("Item " + i + ": " + ex.getMessage());
                            }
                            item = null;
                        } else if (item != null && n.equals(field)) {
                            item.put(field, text.toString());
                            field = null;
                        }
                    }
                }
            } finally {
                x.close();
            }
        }
        res.counts.putAll(imp.finish());
        return res;
    }

    private static HttpRecord burpItem(java.util.Map<String, String> item, java.util.Map<String, String> attrs, int maxBody, String src) {
        UrlParts.Absolute abs = UrlParts.parseAbsolute(item.getOrDefault("url", "").strip());
        if (abs == null) return null;
        Origin origin = abs.origin();
        String protocol = item.get("protocol"), host = item.get("host"), port = item.get("port");
        if (protocol != null && host != null && port != null) {
            try {
                origin = Origin.of(protocol.strip(), host.strip(), Integer.parseInt(port.strip()));
            } catch (NumberFormatException ignored) {
                // keep URL origin
            }
        }
        Instant t = burpTime(item.get("time"));
        byte[] raw = bytes(item.get("request"), "true".equals(attrs.get("request@base64")));
        if (raw == null) return null;
        RequestData req = HttpWire.request(origin, raw, maxBody, t, -1);
        byte[] rawResp = bytes(item.get("response"), "true".equals(attrs.get("response@base64")));
        ResponseData resp = rawResp == null || rawResp.length == 0 ? null : HttpWire.response(rawResp, maxBody, t, -1);
        return new HttpRecord(Provenance.FILE_BURP_XML, null, req, resp, resp == null ? ResponseState.NO_RESPONSE : ResponseState.RECEIVED,
                null, src, null, null);
    }

    private static byte[] bytes(String s, boolean base64) {
        if (s == null) return null;
        if (base64) return decode64(s.strip());
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static Instant burpTime(String s) {
        if (s == null) return Instant.now();
        try {
            return java.time.ZonedDateTime.parse(s.strip(), java.time.format.DateTimeFormatter.ofPattern("EEE MMM dd HH:mm:ss zzz yyyy", Locale.ENGLISH))
                    .toInstant();
        } catch (Exception e) {
            return Instant.now();
        }
    }

    // ------------------------------------------------------------------ references: sitemap.xml, URL lists, CSV

    public static ImportResult sitemap(Path file, RecordImporter imp) throws Exception {
        checkSize(file, ImportLimits.MAX_DOCUMENT_FILE);
        ImportResult res = new ImportResult("sitemap.xml");
        long now = System.currentTimeMillis();
        try (InputStream in = Files.newInputStream(file)) {
            XMLStreamReader x = SafeXml.streamFactory().createXMLStreamReader(in);
            try {
                boolean loc = false, index = false;
                StringBuilder t = new StringBuilder();
                while (x.hasNext()) {
                    int ev = x.next();
                    if (ev == XMLStreamConstants.START_ELEMENT) {
                        if (x.getLocalName().equals("sitemapindex")) index = true;
                        loc = x.getLocalName().equals("loc");
                        t.setLength(0);
                    } else if ((ev == XMLStreamConstants.CHARACTERS || ev == XMLStreamConstants.CDATA) && loc) {
                        if (t.length() < 8192) t.append(x.getText());
                    } else if (ev == XMLStreamConstants.END_ELEMENT && loc) {
                        loc = false;
                        res.items++;
                        if (index) {
                            res.warn("Nested sitemap not fetched: " + t.toString().strip());
                            continue;
                        }
                        reference(t.toString().strip(), "GET", imp, Provenance.FILE_SITEMAP_XML, now, res);
                    }
                }
            } finally {
                x.close();
            }
        }
        res.counts.putAll(imp.finish());
        return res;
    }

    public static ImportResult urlList(Path file, RecordImporter imp) throws IOException {
        checkSize(file, ImportLimits.MAX_DOCUMENT_FILE);
        ImportResult res = new ImportResult("URL list");
        long now = System.currentTimeMillis();
        try (BufferedReader r = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            String line;
            while ((line = r.readLine()) != null) {
                String l = line.strip();
                if (l.isEmpty() || l.startsWith("#")) continue;
                res.items++;
                String method = "GET";
                int sp = l.indexOf(' ');
                if (sp > 0 && sp < 10 && l.substring(0, sp).chars().allMatch(Character::isLetter)) {
                    method = l.substring(0, sp).toUpperCase(Locale.ROOT);
                    l = l.substring(sp + 1).strip();
                }
                reference(l, method, imp, Provenance.FILE_URL_LIST, now, res);
            }
        }
        res.counts.putAll(imp.finish());
        return res;
    }

    /** CSV with a header row containing "url" (required) and optionally "method". */
    public static ImportResult csv(Path file, RecordImporter imp) throws IOException {
        checkSize(file, ImportLimits.MAX_DOCUMENT_FILE);
        ImportResult res = new ImportResult("CSV");
        long now = System.currentTimeMillis();
        List<List<String>> rows = Csv.parse(Files.readString(file, StandardCharsets.UTF_8));
        if (rows.isEmpty()) return res;
        List<String> head = rows.get(0).stream().map(s -> s.strip().toLowerCase(Locale.ROOT).replace("\uFEFF", "")).toList();
        int urlCol = head.indexOf("url"), methodCol = head.indexOf("method");
        if (urlCol < 0) throw new IOException("CSV needs a header row with a \"url\" column");
        for (List<String> row : rows.subList(1, rows.size())) {
            if (row.size() <= urlCol || row.get(urlCol).isBlank()) continue;
            res.items++;
            String m = methodCol >= 0 && row.size() > methodCol && !row.get(methodCol).isBlank() ? row.get(methodCol).strip().toUpperCase(Locale.ROOT) : "GET";
            reference(row.get(urlCol).strip(), m, imp, Provenance.FILE_CSV, now, res);
        }
        res.counts.putAll(imp.finish());
        return res;
    }

    private static void reference(String url, String method, RecordImporter imp, Provenance p, long now, ImportResult res) {
        UrlParts.Absolute abs = UrlParts.parseAbsolute(url);
        if (abs == null) {
            res.warn("Not an absolute http(s) URL: " + SafeZip.printable(url.length() > 120 ? url.substring(0, 120) + "…" : url));
            return;
        }
        if (!method.matches("[A-Z]{1,16}")) method = "GET";
        imp.addReference(abs.origin(), method, abs.parts().target(), false, EvidenceLevel.REFERENCED, p, now);
    }

    // ------------------------------------------------------------------ OpenAPI / Swagger

    static ObjectMapper yamlMapper() {
        LoaderOptions lo = new LoaderOptions();
        lo.setMaxAliasesForCollections(ImportLimits.MAX_YAML_ALIASES);
        lo.setNestingDepthLimit(ImportLimits.MAX_YAML_DEPTH);
        lo.setCodePointLimit((int) ImportLimits.MAX_DOCUMENT_FILE);
        lo.setAllowDuplicateKeys(false);
        lo.setAllowRecursiveKeys(false);
        return new ObjectMapper(YAMLFactory.builder().loaderOptions(lo).build());
    }

    /**
     * Declares every path × method of an OpenAPI 3 / Swagger 2 document. Path parameters become {id} so they line up
     * with observed traffic. Servers without an absolute URL use {@code baseUrl}; no $ref is ever fetched.
     */
    public static ImportResult openApi(Path file, String baseUrl, RecordImporter imp) throws IOException {
        checkSize(file, ImportLimits.MAX_DOCUMENT_FILE);
        ImportResult res = new ImportResult("OpenAPI");
        String text = Files.readString(file, StandardCharsets.UTF_8);
        JsonNode doc;
        try {
            doc = text.stripLeading().startsWith("{") ? Json.MAPPER.readTree(text) : yamlMapper().readTree(text);
        } catch (Exception e) {
            throw new IOException("Could not parse the API description: " + e.getMessage(), e);
        }
        if (doc == null || !(doc.has("openapi") || doc.has("swagger"))) throw new IOException("Not an OpenAPI or Swagger document");
        List<String> bases = new ArrayList<>();
        if (doc.has("swagger")) {
            String host = doc.path("host").asText("");
            String basePath = doc.path("basePath").asText("");
            List<String> schemes = new ArrayList<>();
            doc.path("schemes").forEach(s -> schemes.add(s.asText()));
            if (schemes.isEmpty()) schemes.add("https");
            if (!host.isEmpty()) for (String s : schemes) bases.add(s + "://" + host + basePath);
            else if (baseUrl != null) bases.add(stripSlash(baseUrl) + basePath);
        } else {
            for (JsonNode s : doc.path("servers")) {
                String u = substituteVariables(s.path("url").asText(""), s.path("variables"));
                if (u.startsWith("http://") || u.startsWith("https://")) bases.add(u);
                else if (baseUrl != null) bases.add(stripSlash(baseUrl) + (u.startsWith("/") ? u : "/" + u));
            }
            if (bases.isEmpty() && baseUrl != null) bases.add(baseUrl);
        }
        if (bases.isEmpty()) throw new IOException("The document has no absolute server URL; enter a base URL (for example https://api.example.test)");
        long now = System.currentTimeMillis();
        var fields = doc.path("paths").fieldNames();
        while (fields.hasNext()) {
            String path = fields.next();
            JsonNode item = doc.path("paths").path(path);
            if (item.has("$ref") && !item.path("$ref").asText().startsWith("#/")) res.warn("External $ref not followed: " + item.path("$ref").asText());
            for (String m : HTTP_METHODS) {
                if (!item.has(m)) continue;
                res.items++;
                String template = path.replaceAll("\\{[^/}]*}", "{id}");
                for (String base : bases) {
                    UrlParts.Absolute abs = UrlParts.parseAbsolute(stripSlash(base) + (template.startsWith("/") ? template : "/" + template));
                    if (abs == null) {
                        res.warn("Invalid server URL: " + base);
                        continue;
                    }
                    imp.addReference(abs.origin(), m.toUpperCase(Locale.ROOT), abs.parts().path(), true, EvidenceLevel.DECLARED, Provenance.FILE_OPENAPI, now);
                }
            }
        }
        res.counts.putAll(imp.finish());
        return res;
    }

    private static String stripSlash(String s) {
        return s.endsWith("/") ? s.substring(0, s.length() - 1) : s;
    }

    private static String substituteVariables(String url, JsonNode vars) {
        String out = url;
        var it = vars.fieldNames();
        while (it.hasNext()) {
            String n = it.next();
            out = out.replace("{" + n + "}", vars.path(n).path("default").asText(""));
        }
        return out;
    }

    /** Minimal RFC 4180 reader (quoted fields, doubled quotes, CRLF). */
    static final class Csv {
        static List<List<String>> parse(String s) {
            List<List<String>> rows = new ArrayList<>();
            List<String> row = new ArrayList<>();
            StringBuilder cell = new StringBuilder();
            boolean q = false;
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (q) {
                    if (c == '"' && i + 1 < s.length() && s.charAt(i + 1) == '"') {
                        cell.append('"');
                        i++;
                    } else if (c == '"') q = false;
                    else cell.append(c);
                } else if (c == '"') q = true;
                else if (c == ',') {
                    row.add(cell.toString());
                    cell.setLength(0);
                } else if (c == '\n' || c == '\r') {
                    if (c == '\r' && i + 1 < s.length() && s.charAt(i + 1) == '\n') i++;
                    row.add(cell.toString());
                    cell.setLength(0);
                    rows.add(row);
                    row = new ArrayList<>();
                } else cell.append(c);
            }
            if (cell.length() > 0 || !row.isEmpty()) {
                row.add(cell.toString());
                rows.add(row);
            }
            return rows;
        }
    }

    static InputStream open(Path p) throws IOException {
        return Files.newInputStream(p);
    }

    static BufferedReader reader(InputStream in) {
        return new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
    }
}
