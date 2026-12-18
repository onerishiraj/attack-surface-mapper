package io.attacksurfacemapper.export;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.attacksurfacemapper.assessment.Finding;
import io.attacksurfacemapper.assessment.TestResult;
import io.attacksurfacemapper.domain.Header;
import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.model.Annotation;
import io.attacksurfacemapper.model.Edge;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.FunctionGroup;
import io.attacksurfacemapper.model.LayoutPos;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.model.Recording;
import io.attacksurfacemapper.model.Snapshot;
import io.attacksurfacemapper.project.ProjectStore;
import io.attacksurfacemapper.util.Json;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Builds {@link ExportData}: scope selection under the model read lock, evidence from the store, then redaction. */
public final class ExportBuilder {
    /** Settings that describe how the map was built; capture settings and preferences are never exported. */
    static final Set<String> EXPORTED_SETTINGS = Set.of("normalization", "edges");

    private ExportBuilder() {}

    public static ExportData build(ProjectModel m, ProjectStore storeOrNull, String projectName, ExportOptions o) throws Exception {
        ObjectNode data = Json.COMPACT.createObjectNode();
        List<String> endpointIds = new ArrayList<>();
        m.read(() -> {
            Set<String> ids = o.endpointIds();
            ArrayNode eps = data.putArray("endpoints");
            for (Endpoint e : sorted(m.endpoints(), Endpoint::id)) {
                if (ids != null && !ids.contains(e.id())) continue;
                eps.add(Json.COMPACT.valueToTree(e));
                endpointIds.add(e.id());
            }
            Set<String> in = Set.copyOf(endpointIds);
            ArrayNode edges = data.putArray("edges");
            for (Edge e : sorted(m.edges(), Edge::id)) if (in.contains(e.from()) && in.contains(e.to())) edges.add(Json.COMPACT.valueToTree(e));
            ArrayNode anns = data.putArray("annotations");
            for (Annotation a : sorted(m.annotations(), Annotation::nodeId)) {
                if (!in.contains(a.nodeId())) continue;
                Annotation x = o.includeNotes() ? a : a.withNotes("");
                anns.add(Json.COMPACT.valueToTree(x));
            }
            ArrayNode groups = data.putArray("groups");
            for (FunctionGroup g : sorted(m.groups(), x -> String.format("%08d", x.order) + x.id)) {
                FunctionGroup c = g.copy();
                c.members.keySet().retainAll(in);
                groups.add(Json.COMPACT.valueToTree(c));
            }
            ArrayNode roles = data.putArray("roles");
            sorted(m.roles(), io.attacksurfacemapper.assessment.Role::id).forEach(r -> roles.add(Json.COMPACT.valueToTree(r)));
            data.set("categories", Json.COMPACT.valueToTree(m.categories()));
            ArrayNode tests = data.putArray("tests");
            for (TestResult t : sorted(m.tests(), TestResult::key)) {
                if (!in.contains(t.endpointId())) continue;
                TestResult x = o.includeNotes() ? t : new TestResult(t.endpointId(), t.roleId(), t.categoryId(), t.status(), "",
                        t.evidenceRecordIds(), t.severity(), t.updated());
                tests.add(Json.COMPACT.valueToTree(x));
            }
            ArrayNode analyses = data.putArray("analyses");
            if (o.includeNotes()) {
                for (io.attacksurfacemapper.assessment.AiAnalysis a : sorted(m.analyses(), io.attacksurfacemapper.assessment.AiAnalysis::id)) {
                    if (in.contains(a.endpointId())) analyses.add(Json.COMPACT.valueToTree(a));
                }
            }
            ArrayNode scenarios = data.putArray("scenarios");
            io.attacksurfacemapper.security.ScenarioEngine.Context sc = io.attacksurfacemapper.security.ScenarioEngine.Context.of(m);
            for (Endpoint e : sorted(m.endpoints(), Endpoint::id)) {
                if (!in.contains(e.id())) continue;
                Set<String> dismissed = m.annotation(e.id()).dismissed();
                for (io.attacksurfacemapper.security.Scenario s : io.attacksurfacemapper.security.ScenarioEngine.evaluate(m, e, sc)) {
                    if (dismissed.contains(s.ruleId())) continue;
                    ObjectNode n = scenarios.addObject();
                    n.put("endpointId", s.endpointId());
                    n.put("rule", s.ruleId());
                    n.put("title", s.title());
                    n.put("owasp", s.owasp().label());
                    if (s.api() != null) n.put("api", s.api());
                    n.put("signal", s.confidence().name());
                    n.put("categoryId", s.categoryId());
                    s.evidence().forEach(n.putArray("evidence")::add);
                    s.steps().forEach(n.putArray("steps")::add);
                }
            }
            ArrayNode findings = data.putArray("findings");
            for (Finding f : sorted(m.findings(), Finding::id)) {
                List<String> linked = f.endpointIds().stream().filter(in::contains).toList();
                if (ids != null && linked.isEmpty()) continue;
                Finding x = new Finding(f.id(), f.title(), f.severity(), f.verification(), f.source(), linked, f.roleId(), f.categoryId(),
                        o.includeNotes() ? f.description() : "", o.includeNotes() ? f.remediation() : "", f.evidenceRecordIds(), f.links(),
                        f.externalType(), f.created(), f.updated());
                findings.add(Json.COMPACT.valueToTree(x));
            }
            ArrayNode recs = data.putArray("recordings");
            for (Recording r : sorted(m.recordings(), x -> x.id)) {
                Recording c = Json.read(Json.write(r), Recording.class);
                c.steps.removeIf(s -> !in.contains(s.endpointId()));
                if (ids != null && c.steps.isEmpty()) continue;
                recs.add(Json.COMPACT.valueToTree(c));
            }
            ArrayNode snaps = data.putArray("snapshots");
            if (ids == null) for (Snapshot s : sorted(m.snapshots(), x -> String.format("%020d", x.created()) + x.id())) snaps.add(Json.COMPACT.valueToTree(s));
            ObjectNode lay = data.putObject("layouts");
            for (String view : new java.util.TreeSet<>(m.layoutViews())) {
                Map<String, LayoutPos> l = new java.util.TreeMap<>(m.layout(view));
                if (ids != null) l.keySet().removeIf(k -> !in.contains(k));
                lay.set(view, Json.COMPACT.valueToTree(l));
            }
            ObjectNode sets = data.putObject("settings");
            for (String k : new java.util.TreeSet<>(EXPORTED_SETTINGS)) if (m.setting(k) != null) sets.put(k, m.setting(k));
            return null;
        });
        List<ExportRecord> records = new ArrayList<>();
        if (o.includeEvidence() && storeOrNull != null) {
            for (String id : endpointIds) {
                for (ProjectStore.RecordRow row : storeOrNull.records(id, Math.max(1, o.evidencePerEndpoint()))) {
                    HttpRecord r = storeOrNull.loadRecord(row.id());
                    if (r != null) records.add(toExport(r));
                }
            }
        }
        Redactor red = new Redactor();
        if (o.redact()) {
            red.tree(data);
            records.forEach(red::record);
        }
        return new ExportData(projectName, System.currentTimeMillis(), o, data, records, red.counts());
    }

    private static <T> List<T> sorted(java.util.Collection<T> c, java.util.function.Function<T, String> key) {
        List<T> l = new ArrayList<>(c);
        l.sort(java.util.Comparator.comparing(key));
        return l;
    }

    public static ExportRecord toExport(HttpRecord r) {
        ExportRecord x = new ExportRecord();
        x.id = r.id();
        x.endpointId = r.endpointId();
        x.time = r.time().toEpochMilli();
        x.provenance = r.provenance.name();
        x.tool = r.tool == null ? null : r.tool.name();
        x.session = r.session;
        x.role = r.roleId;
        x.recording = r.recordingId();
        x.state = r.state() == null ? null : r.state().name();
        x.durationMs = r.durationMs();
        x.method = r.request.method();
        x.url = r.request.fullUrl();
        x.httpVersion = r.request.httpVersion();
        for (Header h : r.request.headers()) x.requestHeaders.add(new ExportRecord.H(h.name(), h.value()));
        x.requestBodyLength = r.request.bodyLength();
        setBody(r.request.body(), b -> x.requestBody = b, e -> x.requestBodyEncoding = e);
        if (r.response() != null) {
            x.status = r.response().status();
            x.reason = r.response().reason();
            for (Header h : r.response().headers()) x.responseHeaders.add(new ExportRecord.H(h.name(), h.value()));
            x.responseBodyLength = r.response().bodyLength();
            setBody(r.response().body(), b -> x.responseBody = b, e -> x.responseBodyEncoding = e);
        }
        return x;
    }

    private static void setBody(byte[] body, java.util.function.Consumer<String> text, java.util.function.Consumer<String> enc) {
        if (body == null || body.length == 0) return;
        try {
            String s = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(body)).toString();
            boolean control = s.chars().anyMatch(c -> c < 0x09 || (c > 0x0d && c < 0x20));
            if (!control) {
                text.accept(s);
                enc.accept("text");
                return;
            }
        } catch (CharacterCodingException ignored) {
            // binary
        }
        text.accept(Base64.getEncoder().encodeToString(body));
        enc.accept("base64");
    }
}
