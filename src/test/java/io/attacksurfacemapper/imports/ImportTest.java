package io.attacksurfacemapper.imports;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.assessment.Finding;
import io.attacksurfacemapper.assessment.Severity;
import io.attacksurfacemapper.assessment.Snapshots;
import io.attacksurfacemapper.assessment.TestResult;
import io.attacksurfacemapper.assessment.TestStatus;
import io.attacksurfacemapper.capture.RecordImporter;
import io.attacksurfacemapper.domain.EvidenceLevel;
import io.attacksurfacemapper.export.DataFormats;
import io.attacksurfacemapper.export.ExportBuilder;
import io.attacksurfacemapper.export.ExportData;
import io.attacksurfacemapper.export.ExportOptions;
import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.model.Annotation;
import io.attacksurfacemapper.model.Edge;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.LayoutPos;
import io.attacksurfacemapper.model.Recording;
import io.attacksurfacemapper.settings.Prefs;
import io.attacksurfacemapper.util.Json;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class ImportTest {
    @TempDir
    Path home;
    @TempDir
    Path files;
    MapperApp app;

    @BeforeEach
    void setUp() throws Exception {
        app = new MapperApp(home, new Prefs.Memory(), url -> true);
        app.openInitial();
    }

    @AfterEach
    void tearDown() {
        if (app != null) app.close();
    }

    Endpoint ep(String method, String template) {
        return app.model().read(() -> app.model().endpoints().stream().filter(e -> e.method().equals(method) && e.template().equals(template))
                .findFirst().orElse(null));
    }

    void seedAssessment() throws Exception {
        var m = app.model();
        m.write(() -> m.putRecording(new Recording("rec-1", "Login and browse", "role-user", null, 1)));
        app.ingestor().ingest(Fx.regressionFlows());
        String rooms = ep("GET", "/home/rooms/{id}").id();
        m.write(() -> {
            m.putAnnotation(Annotation.empty(rooms).withNotes("check IDOR").withTags(Set.of("idor")).withBookmarked(true));
            m.putTest(new TestResult(rooms, "role-user", m.categories().get(0).id(), TestStatus.FINDING, "other user's room", List.of(), Severity.HIGH, 5));
            m.putFinding(new Finding("f-1", "IDOR on rooms", Severity.HIGH, Finding.Verification.VERIFIED, Finding.Source.MANUAL, List.of(rooms),
                    "role-user", null, "desc", "fix", List.of(), List.of(), null, 1, 2));
            m.putLayout("directory", rooms, new LayoutPos(10.5, 20, true));
            Edge e = m.edges().iterator().next();
            m.setEdgeState(e.id(), Edge.State.REJECTED);
            m.putSnapshot(Snapshots.capture(m, "baseline", "staging", "Burp target scope", "fp"));
            return null;
        });
        app.saveNow();
    }

    ExportData export(boolean redact, boolean evidence) throws Exception {
        return ExportBuilder.build(app.model(), app.store(), app.current().name(), ExportOptions.defaults().withRedact(redact).withEvidence(evidence));
    }

    @Test
    void bundleRoundTripReproducesTheProjectExactly() throws Exception {
        seedAssessment();
        ExportData before = export(true, false);
        ExportData raw = export(false, false);
        assertEquals(raw.data(), before.data(), "fixture holds no secrets, so redaction changes nothing");
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        DataFormats.bundle(before, b);
        Path f = files.resolve("acme.zip");
        Files.write(f, b.toByteArray());
        String sourceId = app.current().id();
        var info = MapperImport.intoNewProject(app, MapperImport.readDocument(f), null);
        assertNotEquals(sourceId, info.id(), "imported into a new project");
        assertTrue(info.name().endsWith("(imported)"));
        ExportData after = export(false, false);
        java.nio.file.Files.createDirectories(Path.of("build", "roundtrip"));
        Files.writeString(Path.of("build", "roundtrip", "before.json"), Json.MAPPER.writeValueAsString(before.data()));
        Files.writeString(Path.of("build", "roundtrip", "after.json"), Json.MAPPER.writeValueAsString(after.data()));
        assertEquals(before.data(), after.data(), "every entity identical after import");
        // and it survives a reopen from disk
        app.close();
        app = new MapperApp(home, new Prefs.Memory(), url -> true);
        app.open(info);
        assertEquals(before.data(), export(false, false).data(), "identical after reopening the imported project");
        assertEquals(Edge.State.REJECTED, app.model().read(() -> app.model().edges().stream().filter(e -> e.state() == Edge.State.REJECTED).count() == 1
                ? Edge.State.REJECTED : null));
    }

    @Test
    void fullFidelityBundleReproducesEvidenceByteForByte() throws Exception {
        seedAssessment();
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        DataFormats.bundle(export(false, true), b);
        Path f = files.resolve("full.zip");
        Files.write(f, b.toByteArray());
        Endpoint login = ep("POST", "/account/login");
        var row = app.store().records(login.id(), 1).get(0);
        byte[] original = app.store().loadRecord(row.id()).request.body();
        MapperImport.intoNewProject(app, MapperImport.readDocument(f), "Copy");
        var row2 = app.store().records(login.id(), 1).get(0);
        assertEquals(row.id(), row2.id());
        assertArrayEquals(original, app.store().loadRecord(row2.id()).request.body());
        assertEquals(302, app.store().loadRecord(row2.id()).status());
    }

    @Test
    void tamperedBundleNewerSchemaAndUnsafeArchivesAreRefused() throws Exception {
        seedAssessment();
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        DataFormats.bundle(export(true, false), b);
        var entries = io.attacksurfacemapper.export.ExportTestAccess.unzip(b.toByteArray());
        entries.put("project.json", entries.get("project.json").replace("IDOR on rooms", "Changed"));
        Path tampered = files.resolve("t.zip");
        Files.write(tampered, zip(entries));
        IOException e1 = assertThrows(IOException.class, () -> MapperImport.readDocument(tampered));
        assertTrue(e1.getMessage().contains("checksum"));

        ObjectNode doc = (ObjectNode) Json.MAPPER.readTree(entries.get("manifest.json"));
        Path slip = files.resolve("slip.zip");
        Files.write(slip, zip(java.util.Map.of("../../evil.txt", "x", "manifest.json", doc.toString())));
        assertTrue(assertThrows(IOException.class, () -> MapperImport.readDocument(slip)).getMessage().contains("Unsafe entry name"));

        Path bomb = files.resolve("bomb.zip");
        ByteArrayOutputStream bb = new ByteArrayOutputStream();
        try (ZipOutputStream z = new ZipOutputStream(bb)) {
            z.putNextEntry(new ZipEntry("project.json"));
            byte[] zeros = new byte[1 << 20];
            for (int i = 0; i < 300; i++) z.write(zeros);
            z.closeEntry();
        }
        Files.write(bomb, bb.toByteArray());
        assertTrue(assertThrows(IOException.class, () -> MapperImport.readDocument(bomb)).getMessage().contains("zip bomb"));

        ObjectNode newer = (ObjectNode) Json.MAPPER.readTree(entries.get("project.json"));
        newer.put("schemaVersion", ExportData.SCHEMA_VERSION + 1);
        IOException e4 = assertThrows(IOException.class, () -> MapperImport.intoNewProject(app, newer, null));
        assertTrue(e4.getMessage().contains("Update Attack Surface Mapper"));
    }

    static byte[] zip(java.util.Map<String, String> files) throws Exception {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        try (ZipOutputStream z = new ZipOutputStream(b)) {
            for (var e : files.entrySet()) {
                z.putNextEntry(new ZipEntry(e.getKey()));
                z.write(e.getValue().getBytes(StandardCharsets.UTF_8));
                z.closeEntry();
            }
        }
        return b.toByteArray();
    }

    @Test
    void harImportCreatesObservedEndpointsAndHandlesBase64AndMissingResponses() throws Exception {
        String har = """
                {"log":{"version":"1.2","creator":{"name":"test"},"pages":[{"id":"p1","title":"x"}],"entries":[
                 {"startedDateTime":"2026-12-01T10:00:00.000Z","time":42,
                  "request":{"method":"GET","url":"https://shop.example.test/api/v1/items/123?sort=asc","httpVersion":"HTTP/2",
                    "headers":[{"name":":authority","value":"shop.example.test"},{"name":"Accept","value":"*/*"}]},
                  "response":{"status":200,"statusText":"OK","headers":[{"name":"Content-Type","value":"application/json"}],
                    "content":{"size":11,"mimeType":"application/json","text":"eyJpZCI6MTIzfQ==","encoding":"base64"}}},
                 {"startedDateTime":"2026-12-01T10:00:01.000Z","time":-1,
                  "request":{"method":"POST","url":"https://shop.example.test/api/v1/cart","headers":[],
                    "postData":{"mimeType":"application/x-www-form-urlencoded","params":[{"name":"sku","value":"A1"}]}},
                  "response":{"status":0,"headers":[],"content":{"size":0}}},
                 {"request":{"method":"GET","url":"not a url"},"response":{"status":200}}
                ]}}""";
        Path f = files.resolve("x.har");
        Files.writeString(f, har);
        assertEquals(FileImporters.Format.HAR, FileImporters.detect(f));
        ImportResult r = FileImporters.har(f, app.newImporter(false), 1 << 20, () -> false);
        assertEquals(3, r.items);
        assertEquals(2, r.count(RecordImporter.Outcome.ADDED));
        assertEquals(1, r.warnings.size());
        Endpoint item = ep("GET", "/api/v1/items/{id}");
        assertNotNull(item);
        assertEquals(EvidenceLevel.CONFIRMED, item.evidence());
        assertTrue(item.responseFields().contains("id"), "base64 body decoded");
        assertTrue(ep("POST", "/api/v1/cart").hasNoResponse(), "status 0 is 'no response', not an HTTP error");
        ImportResult again = FileImporters.har(f, app.newImporter(false), 1 << 20, () -> false);
        assertEquals(2, again.count(RecordImporter.Outcome.DUPLICATE), "re-import is de-duplicated");
    }

    @Test
    void burpXmlImportsWithInlineDoctypeButNeverExpandsEntities() throws Exception {
        Path secret = files.resolve("secret.txt");
        Files.writeString(secret, "TOP-SECRET-FILE-CONTENT");
        String req = java.util.Base64.getEncoder().encodeToString("GET /admin/panel HTTP/1.1\r\nHost: intranet.example.test\r\n\r\n".getBytes());
        String resp = java.util.Base64.getEncoder().encodeToString("HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\nno".getBytes());
        String xml = "<?xml version=\"1.0\"?>\n<!DOCTYPE items [\n<!ELEMENT items (item*)>\n<!ATTLIST items burpVersion CDATA \"\">\n"
                + "<!ENTITY xxe SYSTEM \"" + secret.toUri() + "\">\n"
                + "<!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">"
                + "<!ENTITY lol3 \"&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;\">\n]>\n"
                + "<items burpVersion=\"2025.11.6\" exportTime=\"Tue Dec 16 10:00:00 UTC 2026\">\n"
                + "<item><time>Tue Dec 16 10:00:00 UTC 2026</time><url><![CDATA[https://intranet.example.test/admin/panel]]></url>"
                + "<host ip=\"10.0.0.1\">intranet.example.test</host><port>443</port><protocol>https</protocol><method>GET</method>"
                + "<path>/admin/panel&xxe;&lol3;</path><extension>null</extension><request base64=\"true\">" + req + "</request>"
                + "<status>403</status><responselength>2</responselength><mimetype>text</mimetype><response base64=\"true\">" + resp
                + "</response><comment>&xxe;</comment></item>\n</items>\n";
        Path f = files.resolve("burp.xml");
        Files.writeString(f, xml);
        assertEquals(FileImporters.Format.BURP_XML, FileImporters.detect(f));
        ImportResult r = FileImporters.burpXml(f, app.newImporter(false), 1 << 20, () -> false);
        assertEquals(1, r.count(RecordImporter.Outcome.ADDED), r.summary() + " " + r.warnings);
        Endpoint e = ep("GET", "/admin/panel");
        assertNotNull(e);
        assertEquals(1L, e.statusCounts().get(403));
        ExportData all = ExportBuilder.build(app.model(), app.store(), "x", ExportOptions.defaults().withRedact(false).withEvidence(true));
        String dump = Json.write(DataFormats.jsonDocument(all));
        assertFalse(dump.contains("TOP-SECRET-FILE-CONTENT"), "external entity never resolved");
        assertFalse(dump.contains("lollol"), "internal entities never expanded");
    }

    @Test
    void referenceImportsNeverFetchAndRespectScope() throws Exception {
        Path sm = files.resolve("sitemap.xml");
        Files.writeString(sm, "<?xml version=\"1.0\"?><urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">"
                + "<url><loc>https://www.example.test/about</loc></url><url><loc>https://www.example.test/blog/2026/hello</loc></url></urlset>");
        ImportResult s = FileImporters.sitemap(sm, app.newImporter(false));
        assertEquals(2, s.count(RecordImporter.Outcome.REFERENCE));
        assertEquals(EvidenceLevel.REFERENCED, ep("GET", "/about").evidence());
        Path idx = files.resolve("index.xml");
        Files.writeString(idx, "<sitemapindex><sitemap><loc>https://www.example.test/sitemap-2.xml</loc></sitemap></sitemapindex>");
        ImportResult si = FileImporters.sitemap(idx, app.newImporter(false));
        assertEquals(0, si.count(RecordImporter.Outcome.REFERENCE));
        assertTrue(si.warnings.get(0).contains("not fetched"));

        Path urls = files.resolve("urls.txt");
        Files.writeString(urls, "# comment\nhttps://www.example.test/a?x=1\nPOST https://www.example.test/b\nftp://nope\nhttps://out.example.org/c\n");
        MapperApp scoped = app;
        RecordImporter imp = new RecordImporter(scoped.ingestor(), scoped.dedup(), scoped.captureSettings().resourcePolicy(),
                (o, t) -> o.host().equals("www.example.test"));
        ImportResult u = FileImporters.urlList(urls, imp);
        assertEquals(2, u.count(RecordImporter.Outcome.REFERENCE));
        assertEquals(1, u.count(RecordImporter.Outcome.OUT_OF_SCOPE));
        assertEquals(1, u.warnings.size());
        assertNotNull(ep("POST", "/b"));

        Path csv = files.resolve("eps.csv");
        Files.writeString(csv, "﻿Method,URL,Note\nDELETE,\"https://www.example.test/items/42\",\"a, b\"\n,https://www.example.test/c,\n");
        ImportResult c = FileImporters.csv(csv, app.newImporter(false));
        assertEquals(2, c.count(RecordImporter.Outcome.REFERENCE));
        assertNotNull(ep("DELETE", "/items/{id}"));
    }

    @Test
    void openApiDeclaresOperationsAndRejectsYamlBombs() throws Exception {
        Path y = files.resolve("api.yaml");
        Files.writeString(y, """
                openapi: 3.0.3
                info: {title: Rooms, version: "1"}
                servers:
                  - url: https://{env}.rooms.example.test/v2
                    variables: {env: {default: api}}
                  - url: /relative
                paths:
                  /rooms/{roomId}:
                    get: {responses: {"200": {description: ok}}}
                    patch: {responses: {"200": {description: ok}}}
                  /rooms:
                    post: {responses: {"201": {description: ok}}}
                  /remote:
                    $ref: 'https://evil.example.test/spec.yaml#/x'
                """);
        assertEquals(FileImporters.Format.OPENAPI, FileImporters.detect(y));
        ImportResult r = FileImporters.openApi(y, null, app.newImporter(false));
        assertEquals(3, r.items);
        Endpoint get = ep("GET", "/v2/rooms/{id}");
        assertNotNull(get, "path parameters line up with observed {id}");
        assertEquals(EvidenceLevel.DECLARED, get.evidence());
        assertEquals("api.rooms.example.test", get.origin().host());
        assertTrue(r.warnings.stream().anyMatch(w -> w.contains("not followed")));

        Path bomb = files.resolve("bomb.yaml");
        StringBuilder b = new StringBuilder("openapi: 3.0.0\na: &a [x,x,x,x,x,x,x,x,x]\n");
        char prev = 'a';
        for (char c = 'b'; c <= 'z'; c++) {
            b.append(c).append(": &").append(c).append(" [*").append(prev);
            for (int i = 0; i < 8; i++) b.append(",*").append(prev);
            b.append("]\n");
            prev = c;
        }
        Files.writeString(bomb, b.toString());
        // Aliases are capped by LoaderOptions, and Jackson does not expand them into copies, so this stays tiny.
        long t0 = System.nanoTime();
        try {
            ImportResult br = FileImporters.openApi(bomb, "https://x.test", app.newImporter(false));
            assertEquals(0, br.items);
        } catch (IOException ex) {
            assertTrue(ex.getMessage().toLowerCase().contains("alias"), ex.getMessage());
        }
        JsonNode tree = FileImporters.yamlMapper().readTree(Files.readString(bomb));
        assertTrue(Json.write(tree).length() < 10_000, "aliases not expanded");
        assertTrue(System.nanoTime() - t0 < 2_000_000_000L, "bounded time");

        Path rel = files.resolve("rel.json");
        Files.writeString(rel, "{\"swagger\":\"2.0\",\"basePath\":\"/api\",\"paths\":{\"/users/{id}\":{\"get\":{}}}}");
        assertThrows(IOException.class, () -> FileImporters.openApi(rel, null, app.newImporter(false)), "needs a base URL");
        FileImporters.openApi(rel, "https://legacy.example.test/", app.newImporter(false));
        assertNotNull(ep("GET", "/api/users/{id}"));
    }
}
