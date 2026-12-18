package io.attacksurfacemapper.export;

import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.assessment.Finding;
import io.attacksurfacemapper.assessment.Severity;
import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.graph.Projections;
import io.attacksurfacemapper.layout.Scene;
import io.attacksurfacemapper.model.Annotation;
import io.attacksurfacemapper.settings.Prefs;
import io.attacksurfacemapper.ui.Theme;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static org.junit.jupiter.api.Assertions.*;

class ExportTest {
    /** Strings that must never appear in a default (redacted) export, in any format. */
    static final List<String> CANARIES = List.of("CANARY", "AKIAABCDEFGHIJKLMNOP", "98765432");

    @TempDir
    Path home;
    MapperApp app;

    @BeforeEach
    void setUp() throws Exception {
        app = new MapperApp(home, new Prefs.Memory(), url -> true);
        app.openInitial();
        String jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDQU5BUlkifQ.CANARYsig123";
        app.ingestor().ingest(List.of(
                Fx.get("/oauth/callback?code=CANARY_CODE&state=CANARY_STATE&page=2&access_token=CANARY_QTOKEN")
                        .header("Authorization", "Bearer CANARYa1b2c3d4e5f6")
                        .header("Cookie", "sid=CANARY_COOKIE1; theme=dark")
                        .header("X-API-Key", "CANARY_APIKEY")
                        .header("Referer", "https://app.acme.test/login?token=CANARY_REF")
                        .status(302).respHeader("Location", "/home?code=CANARY_LOC")
                        .respHeader("Set-Cookie", "session=CANARY_SETC; Path=/; HttpOnly").at(1).build(),
                Fx.req("POST", "/account/login").body("application/x-www-form-urlencoded", "user=alice&password=CANARY_FORMPW").at(2).build(),
                Fx.req("POST", "/upload").body("multipart/form-data; boundary=XX",
                        "--XX\r\nContent-Disposition: form-data; name=\"secret\"\r\n\r\nCANARY_MP\r\n--XX\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--XX--\r\n").at(3).build(),
                Fx.req("POST", "/api/profile").body("application/json", "{\"user\":{\"apiKey\":\"CANARY_JSON\",\"pin\":98765432,\"data\":\"" + jwt + "\"}}")
                        .respBody("application/json", "{\"ok\":true,\"aws\":\"AKIAABCDEFGHIJKLMNOP\"}").at(4).build(),
                Fx.req("POST", "/api/graphql").body("application/json", "{\"query\":\"mutation login($password:String){login(password:$password)}\",\"variables\":{\"password\":\"CANARY_GQL\"}}").at(5).build(),
                Fx.get("/settings").respBody("text/html", "<form><input type=\"hidden\" name=\"csrf_token\" value=\"CANARY_HTML\"><input name=\"q\" value=\"visible\"></form>").at(6).build()));
        var m = app.model();
        String ep = m.read(() -> m.endpoints().stream().filter(e -> e.template().equals("/settings")).findFirst().orElseThrow().id());
        m.write(() -> {
            m.putAnnotation(Annotation.empty(ep).withNotes("reused password=CANARY_NOTE from the wiki"));
            m.putFinding(new Finding("f1", "Token in URL", Severity.HIGH, Finding.Verification.UNVERIFIED, Finding.Source.BURP_SCANNER,
                    List.of(ep), null, null, "Request had Authorization: Bearer CANARY_FINDINGBEARER123 and " + jwt, "", List.of(), List.of(),
                    null, 1, 1));
        });
        app.saveNow();
    }

    @AfterEach
    void tearDown() {
        if (app != null) app.close();
    }

    ExportData data(boolean redact) throws Exception {
        return ExportBuilder.build(app.model(), app.store(), "Acme", ExportOptions.defaults().withEvidence(true).withRedact(redact));
    }

    Scene scene() {
        var m = app.model();
        return m.read(() -> Projections.hierarchy(m, new EndpointFilter(), new Projections.Options(), Projections.TextMeasure.APPROX, false).scene());
    }

    /** Every format rendered to text (zips inflated entry by entry). */
    Map<String, String> allFormats(ExportData d) throws Exception {
        Map<String, String> out = new LinkedHashMap<>();
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        DataFormats.json(d, b);
        out.put("json", b.toString(StandardCharsets.UTF_8));
        b = new ByteArrayOutputStream();
        DataFormats.bundle(d, b);
        unzip(b.toByteArray()).forEach((k, v) -> out.put("bundle/" + k, v));
        b = new ByteArrayOutputStream();
        DataFormats.csvZip(d, b);
        unzip(b.toByteArray()).forEach((k, v) -> out.put("csv/" + k, v));
        b = new ByteArrayOutputStream();
        DataFormats.har(d, b);
        out.put("har", b.toString(StandardCharsets.UTF_8));
        Scene s = scene();
        Theme t = Theme.of(Theme.Mode.DARK, new java.awt.Font("Dialog", java.awt.Font.PLAIN, 12), new java.awt.Font("Monospaced", java.awt.Font.PLAIN, 12));
        out.put("graphml", GraphFormats.graphml(s, d.redacted()));
        out.put("dot", GraphFormats.dot(s, d.redacted()));
        out.put("mermaid", GraphFormats.mermaid(s, d.redacted()));
        out.put("svg", GraphFormats.svg(s, t, d.redacted()));
        out.put("html", HtmlReport.render(d, s, t));
        b = new ByteArrayOutputStream();
        GraphFormats.pdf(s, t, "Acme map", b);
        out.put("pdf", b.toString(StandardCharsets.ISO_8859_1));
        return out;
    }

    static Map<String, String> unzip(byte[] zip) throws Exception {
        Map<String, String> out = new LinkedHashMap<>();
        try (ZipInputStream z = new ZipInputStream(new ByteArrayInputStream(zip))) {
            ZipEntry e;
            while ((e = z.getNextEntry()) != null) out.put(e.getName(), new String(z.readAllBytes(), StandardCharsets.UTF_8));
        }
        return out;
    }

    @Test
    void defaultExportsContainNoSecretInAnyFormat() throws Exception {
        ExportData d = data(true);
        assertFalse(d.records().isEmpty(), "evidence included");
        assertTrue(d.redactions().values().stream().mapToInt(Integer::intValue).sum() > 0);
        for (var e : allFormats(d).entrySet()) {
            for (String c : CANARIES) assertFalse(e.getValue().contains(c), e.getKey() + " leaks " + c + ":\n" + snippet(e.getValue(), c));
        }
        String har = allFormats(d).get("har");
        assertTrue(har.contains("theme=") && har.contains("page=2") && har.contains("visible"), "non-secret data kept");
        assertTrue(har.contains("[redacted]"));
        String eps = allFormats(d).get("csv/endpoints.csv");
        String login = eps.lines().filter(l -> l.contains("/account/login")).findFirst().orElseThrow();
        assertEquals(1, login.split("FORM:password", -1).length - 1, "each parameter listed once: " + login);
        java.nio.file.Files.createDirectories(Path.of("build", "export-preview"));
        for (var e : allFormats(d).entrySet()) java.nio.file.Files.writeString(Path.of("build", "export-preview", e.getKey().replace('/', '_')), e.getValue());
    }

    @Test
    void fullFidelityExportKeepsEvidenceOnlyWhenAskedFor() throws Exception {
        String json = allFormats(data(false)).get("json");
        assertTrue(json.contains("CANARY_FORMPW"), "full-fidelity keeps raw evidence");
        assertTrue(json.contains("\"redacted\" : false"));
    }

    @Test
    void storedExamplesAreMaskedAtCaptureTime() {
        var m = app.model();
        List<String> ex = m.read(() -> m.endpoints().stream().filter(e -> e.template().equals("/oauth/callback")).findFirst().orElseThrow().examples());
        assertEquals(1, ex.size());
        assertFalse(ex.get(0).contains("CANARY"), ex.get(0));
        assertTrue(ex.get(0).contains("page=2"));
    }

    static String snippet(String s, String c) {
        int i = s.indexOf(c);
        return s.substring(Math.max(0, i - 120), Math.min(s.length(), i + 60));
    }

    @Test
    void hostileLabelsAreEscapedInEveryFormat() {
        String evil = "/a\"b<c>&d]]>\u0001</script><img src=x onerror=alert(1)>";
        Scene s = new Scene();
        Scene.Node n = new Scene.Node("x", Scene.NodeKind.ENDPOINT, evil);
        n.method = "GET";
        n.w = 100;
        n.h = 20;
        s.add(n);
        Scene.Node o = new Scene.Node("o", Scene.NodeKind.ORIGIN, "=cmd|' /C calc'!A0");
        o.w = 100;
        o.h = 20;
        s.add(o);
        s.edges.add(new Scene.Edge("o", "x", "LINKS", Scene.EdgeStyle.SOLID, true));
        String svg = GraphFormats.svg(s, Theme.of(Theme.Mode.DARK, new java.awt.Font("Dialog", java.awt.Font.PLAIN, 12), new java.awt.Font("Monospaced", java.awt.Font.PLAIN, 12)), false);
        assertFalse(svg.contains("<img") || svg.contains("</script>") || svg.contains("\u0001") || svg.contains("<c>"), svg);
        assertTrue(svg.contains("&lt;img"));
        String gml = GraphFormats.graphml(s, false);
        assertFalse(gml.contains("<img") || gml.contains("]]>") || gml.contains("\u0001"));
        String dot = GraphFormats.dot(s, false);
        assertTrue(dot.contains("\\\"b"), dot);
        String mm = GraphFormats.mermaid(s, false);
        assertFalse(mm.contains("<") || mm.contains("click"), mm);
        assertEquals("'=cmd|' /C calc'!A0".replace("\"", ""), Esc.csv("=cmd|' /C calc'!A0").replace("\"", "").replace("''", "'"));
        assertTrue(Esc.csv("=1+1").startsWith("\"'="), "formula neutralised");
        assertTrue(Esc.csv("@SUM(A1)").startsWith("\"'@"));
        assertEquals("plain", Esc.csv("plain"));
        assertEquals("\"a,\"\"b\"\"\"", Esc.csv("a,\"b\""));
        String script = Esc.jsonForScript("{\"p\":\"</script><!-- \"}");
        assertFalse(script.contains("</script>") || script.contains("<!--") || script.contains(" "));
    }

    @Test
    void htmlReportIsOfflineAndInert() throws Exception {
        String html = allFormats(data(true)).get("html");
        assertTrue(html.contains("default-src 'none'"));
        assertFalse(html.matches("(?s).*(src|href)=\"(https?:)?//.*"), "no external resource references");
        assertFalse(html.contains("innerHTML"), "data inserted with textContent only");
        assertTrue(html.contains("<h2>Test ideas</h2>") && html.contains("\"ideas\":[{"), "test ideas section with data");
    }

    @Test
    void testIdeasAreExportedToJsonAndCsv() throws Exception {
        ExportData d = data(true);
        assertTrue(d.array("scenarios").size() > 0, "scenarios exported");
        var first = d.array("scenarios").get(0);
        assertTrue(first.path("owasp").asText().startsWith("A"), first.toString());
        assertTrue(first.path("evidence").size() > 0);
        String csv = DataFormats.csvFiles(d).get("test-ideas.csv");
        assertTrue(csv.startsWith("endpoint,signal,scenario,owasp,api_top10,checklist,evidence,steps"));
        assertTrue(csv.split("\r\n").length > 1);
    }

    @Test
    void pdfAndPngAreWellFormed() throws Exception {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        GraphFormats.pdf(scene(), Theme.of(Theme.Mode.LIGHT, new java.awt.Font("Dialog", java.awt.Font.PLAIN, 12), new java.awt.Font("Monospaced", java.awt.Font.PLAIN, 12)), "Map (Acme) \\ é", b);
        String pdf = b.toString(StandardCharsets.ISO_8859_1);
        assertTrue(pdf.startsWith("%PDF-1.4") && pdf.endsWith("%%EOF\n"));
        assertTrue(pdf.contains("(Map \\(Acme\\) \\\\ ?)"), "title escaped");
        int xref = Integer.parseInt(pdf.substring(pdf.lastIndexOf("startxref\n") + 10, pdf.lastIndexOf("\n%%EOF")).strip());
        assertTrue(pdf.startsWith("xref", xref), "xref offset correct");
        b = new ByteArrayOutputStream();
        GraphFormats.png(scene(), Theme.of(Theme.Mode.DARK, new java.awt.Font("Dialog", java.awt.Font.PLAIN, 12), new java.awt.Font("Monospaced", java.awt.Font.PLAIN, 12)), b);
        var img = javax.imageio.ImageIO.read(new ByteArrayInputStream(b.toByteArray()));
        assertTrue(img.getWidth() >= 400 && img.getWidth() <= GraphFormats.MAX_IMAGE_SIDE);
    }

    @Test
    void dialogWriterProducesEveryFormatAtomicallyWithoutSecrets(@TempDir Path out) throws Exception {
        ExportData d = data(true);
        Scene s = scene();
        Theme t = Theme.of(Theme.Mode.DARK, new java.awt.Font("Dialog", java.awt.Font.PLAIN, 12), new java.awt.Font("Monospaced", java.awt.Font.PLAIN, 12));
        for (var f : io.attacksurfacemapper.ui.dialogs.ExportDialog.Format.values()) {
            Path p = out.resolve("x-" + f.name());
            java.nio.file.Files.writeString(p, "old");
            io.attacksurfacemapper.ui.dialogs.ExportDialog.write(f, d, s, t, p);
            byte[] b = java.nio.file.Files.readAllBytes(p);
            assertTrue(b.length > 100, f + " written");
            String text = f.name().equals("BUNDLE") || f.name().equals("CSV") ? String.join("\n", unzip(b).values()) : new String(b, StandardCharsets.ISO_8859_1);
            for (String c : CANARIES) assertFalse(text.contains(c), f + " leaks " + c);
        }
        try (var list = java.nio.file.Files.list(out)) {
            assertTrue(list.noneMatch(p -> p.getFileName().toString().endsWith(".tmp")), "no temp files left");
        }
    }

    @Test
    void scopedExportOnlyContainsSelectedEndpoints() throws Exception {
        var m = app.model();
        String ep = m.read(() -> m.endpoints().stream().filter(e -> e.template().equals("/settings")).findFirst().orElseThrow().id());
        ExportData d = ExportBuilder.build(m, app.store(), "Acme", ExportOptions.defaults().withScope("Selection", Set.of(ep)));
        assertEquals(1, d.array("endpoints").size());
        assertEquals(1, d.array("findings").size());
        assertEquals(0, d.array("snapshots").size());
        assertTrue(d.records().isEmpty(), "evidence off by default");
    }
}
