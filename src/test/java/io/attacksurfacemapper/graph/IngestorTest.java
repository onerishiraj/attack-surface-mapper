package io.attacksurfacemapper.graph;

import io.attacksurfacemapper.domain.EvidenceLevel;
import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.domain.ResourceKind;
import io.attacksurfacemapper.domain.ResponseData;
import io.attacksurfacemapper.domain.ToolKind;
import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.model.Confidence;
import io.attacksurfacemapper.model.Edge;
import io.attacksurfacemapper.model.EdgeType;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.FunctionGroup;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.model.Recording;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

class IngestorTest {
    final ProjectModel model = new ProjectModel();
    final Ingestor ing = Fx.ingestor(model);

    Optional<Endpoint> ep(String originLabel, String method, String display) {
        return model.read(() -> model.endpoints().stream()
                .filter(e -> e.origin().label().equals(originLabel) && e.method().equals(method) && e.displayPath().equals(display))
                .findFirst());
    }

    List<Edge> edges(EdgeType t) {
        return model.read(() -> model.edges().stream().filter(e -> e.type() == t).toList());
    }

    @Test
    void regressionFlowsProduceSeparateCorrectEndpoints() {
        ing.ingest(Fx.regressionFlows());
        String app = "https://app.acme.test";
        Endpoint rooms = ep(app, "GET", "/home/rooms/{id}").orElseThrow();
        assertEquals(2, rooms.count(), "17 and 203 merge into one template");
        assertTrue(rooms.examples().containsAll(List.of("/home/rooms/17", "/home/rooms/203")), "raw examples kept");
        assertTrue(ep(app, "PATCH", "/home/rooms/{id}").isPresent(), "method separates endpoints");
        assertTrue(ep(app, "POST", "/api/v1/orders").isPresent());
        assertTrue(ep(app, "POST", "/api/v2/orders").isPresent(), "API versions stay distinct");
        assertTrue(ep(app, "POST", "/api/graphql · query getUser").isPresent());
        assertTrue(ep(app, "POST", "/api/graphql · mutation renameRoom").isPresent());
        assertTrue(model.read(() -> model.endpoints().stream().anyMatch(e -> e.displayPath().contains("anonymous #"))));
        assertTrue(ep("http://app.acme.test", "GET", "/home").isPresent(), "http vs https are different origins");
        assertTrue(ep("https://app.acme.test:8443", "GET", "/admin/").isPresent(), "same host, other port is another origin");
        assertEquals(ResourceKind.SCRIPT, ep("https://cdn.acme.test", "GET", "/static/app.js").orElseThrow().resourceKind());
        assertEquals(ResourceKind.IMAGE, ep("https://cdn.acme.test", "GET", "/static/logo.png").orElseThrow().resourceKind());
        assertEquals(ToolKind.PROXY, rooms.tools().iterator().next());
    }

    @Test
    void missingResponseIsNotAnHttpError() {
        ing.ingest(Fx.regressionFlows());
        Endpoint user = ep("https://app.acme.test", "GET", "/api/v1/users/{id}").orElseThrow();
        assertEquals(1L, user.statusCounts().get(200));
        assertEquals(1L, user.statusCounts().get(Endpoint.NO_RESPONSE));
        assertTrue(user.statusCounts().keySet().stream().noneMatch(s -> s >= 400 && s < 600));
        assertEquals(EvidenceLevel.CONFIRMED, user.evidence());
    }

    @Test
    void lateResponseResolvesPendingRecord() {
        HttpRecord pending = Fx.get("/home/floors").status(null).build();
        ing.ingest(List.of(pending));
        Endpoint e = ep("https://app.acme.test", "GET", "/home/floors").orElseThrow();
        assertEquals(EvidenceLevel.REQUEST_ONLY, e.evidence());
        pending.complete(new ResponseData(204, "", List.of(), null, 0, Fx.T0.plusMillis(30)), 30L, "burp-timing");
        ing.resolve(List.of(pending));
        assertEquals(Set.of(204), e.statusCounts().keySet());
        assertEquals(EvidenceLevel.CONFIRMED, e.evidence());
        assertEquals(30L, e.averageDurationMs());
    }

    @Test
    void redirectRefererAndLinkEdgesCarryEvidenceAndTypedConfidence() {
        ing.ingest(Fx.regressionFlows());
        Endpoint login = ep("https://app.acme.test", "POST", "/account/login").orElseThrow();
        Endpoint profile = ep("https://app.acme.test", "GET", "/account/profile").orElseThrow();
        Edge redirect = edges(EdgeType.REDIRECTS).stream().filter(e -> e.from().equals(login.id())).findFirst().orElseThrow();
        assertEquals(profile.id(), redirect.to());
        assertEquals(Confidence.CONFIRMED, redirect.confidence());
        assertTrue(redirect.evidence().get(0).text().contains("302 Location: /account/profile"));
        assertFalse(redirect.heuristic());

        Endpoint home = ep("https://app.acme.test", "GET", "/home").orElseThrow();
        Endpoint rooms = ep("https://app.acme.test", "GET", "/home/rooms/{id}").orElseThrow();
        Edge referer = edges(EdgeType.REFERER).stream().filter(e -> e.to().equals(rooms.id())).findFirst().orElseThrow();
        assertEquals(home.id(), referer.from());
        assertEquals(2, referer.count());
        assertTrue(referer.heuristic(), "referer edges are drawn as heuristic");

        Set<String> linkTargets = edges(EdgeType.LINKS).stream().filter(e -> e.from().equals(home.id())).map(Edge::to).collect(Collectors.toSet());
        assertTrue(linkTargets.contains(rooms.id()));
        assertTrue(linkTargets.contains(login.id()), "POST form action becomes POST reference");
        // cross-scheme redirect http → https recorded
        Endpoint httpHome = ep("http://app.acme.test", "GET", "/home").orElseThrow();
        assertTrue(edges(EdgeType.REDIRECTS).stream().anyMatch(e -> e.from().equals(httpHome.id()) && e.to().equals(home.id())));
    }

    @Test
    void noCausalOrTemporalEdgesByDefault() {
        ing.ingest(Fx.regressionFlows());
        assertTrue(edges(EdgeType.TEMPORAL).isEmpty());
        assertTrue(edges(EdgeType.WORKFLOW).isEmpty(), "workflow edges only exist inside a recording");
    }

    @Test
    void temporalEdgesStayWithinOneOriginSessionAndTool() {
        Ingestor t = Fx.ingestor(model, IngestConfig.defaults((o, x) -> true).withEdges(true, true, true));
        t.ingest(List.of(
                Fx.get("/a").at(0).build(),
                Fx.get("/x").origin(Fx.CDN).at(100).build(),
                Fx.get("/b").at(200).build(),
                Fx.get("/c").tool(ToolKind.REPEATER).at(300).build(),
                Fx.get("/d").at(5000).build()));
        List<Edge> tmp = edges(EdgeType.TEMPORAL);
        assertEquals(1, tmp.size(), tmp.toString());
        Edge e = tmp.get(0);
        assertEquals(Confidence.LOW, e.confidence());
        assertTrue(e.heuristic());
        assertEquals(ep("https://app.acme.test", "GET", "/a").orElseThrow().id(), e.from());
        assertEquals(ep("https://app.acme.test", "GET", "/b").orElseThrow().id(), e.to());
    }

    @Test
    void outOfScopeReferencesAreNotCreated() {
        ing.ingest(List.of(Fx.get("/p").respBody("text/html", "<a href=\"https://tracker.example.test/pixel\">x</a><script src=\"/app.js\"></script>").build()));
        assertTrue(model.read(() -> model.endpoints().stream().noneMatch(e -> e.origin().host().equals("tracker.example.test"))));
        Endpoint js = ep("https://app.acme.test", "GET", "/app.js").orElseThrow();
        assertEquals(EvidenceLevel.REFERENCED, js.evidence(), "referenced only, never claimed as observed");
        assertEquals(0, js.count());
    }

    @Test
    void redirectLoopsAreRetainedAsCycles() {
        ing.ingest(List.of(
                Fx.get("/a").status(302).respHeader("Location", "/b").at(0).build(),
                Fx.get("/b").status(302).respHeader("Location", "/a").at(10).build(),
                Fx.get("/a").status(302).respHeader("Location", "/b").at(20).build()));
        List<Edge> r = edges(EdgeType.REDIRECTS);
        assertEquals(2, r.size());
        Edge ab = r.stream().filter(e -> e.count() == 2).findFirst().orElseThrow();
        assertNotNull(ab);
    }

    @Test
    void workflowRecordingFlagsPossiblyParallelSteps() {
        Recording rec = new Recording("rec-1", "Edit room", "role-user", null, 0);
        model.write(() -> model.putRecording(rec));
        ing.ingest(List.of(
                Fx.get("/home").at(0).build(),
                Fx.get("/home/rooms/17").at(1000).build(),
                Fx.get("/api/v1/events").at(1100).build(),   // 100 ms later: possibly parallel
                Fx.get("/static/logo.png").respBody("image/png", "x").at(1200).build())); // static: excluded
        Recording r = model.read(() -> model.recording("rec-1"));
        assertEquals(3, r.steps.size());
        assertFalse(r.steps.get(1).concurrent());
        assertTrue(r.steps.get(2).concurrent());
        List<Edge> wf = edges(EdgeType.WORKFLOW);
        assertEquals(2, wf.size());
        assertTrue(wf.stream().anyMatch(e -> e.confidence() == Confidence.LOW && e.evidence().get(0).text().contains("may be parallel")));
        assertTrue(wf.stream().allMatch(e -> "rec-1".equals(e.qualifier())));
        assertTrue(ep("https://app.acme.test", "GET", "/home").orElseThrow().roles().contains("role-user"));

        rec.state = Recording.State.STOPPED;
        ing.ingest(List.of(Fx.get("/later").at(2000).build()));
        assertEquals(3, model.read(() -> model.recording("rec-1")).steps.size(), "stopped recording takes no steps");
    }

    @Test
    void groupRulesSuggestButNeverConfirm() {
        FunctionGroup g = new FunctionGroup("g-id", "Identity", 0, 0);
        g.rules.add(new FunctionGroup.Rule("r", FunctionGroup.Rule.Kind.PATH_SEGMENT, "login|logout|profile", true));
        g.rules.add(new FunctionGroup.Rule("bad", FunctionGroup.Rule.Kind.PATH_REGEX, "([unclosed", true));
        model.write(() -> model.putGroup(g));
        ing.ingest(Fx.regressionFlows());
        FunctionGroup after = model.read(() -> model.group("g-id"));
        assertFalse(after.members.isEmpty());
        assertTrue(after.members.values().stream().allMatch(m -> m.status() == FunctionGroup.MemberStatus.SUGGESTED));
        assertTrue(after.members.values().iterator().next().reason().startsWith("rule: path segment"));
        assertNotNull(GroupClassifier.validate("([unclosed"));
    }

    @Test
    void sameExchangeFingerprintIsStableAndSensitiveToContent() {
        HttpRecord a = Fx.get("/x").respBody("text/plain", "1").build();
        HttpRecord b = Fx.get("/x").respBody("text/plain", "1").build();
        HttpRecord c = Fx.get("/x").respBody("text/plain", "2").build();
        assertEquals(a.fingerprint(), b.fingerprint());
        assertNotEquals(a.fingerprint(), c.fingerprint());
    }
}
