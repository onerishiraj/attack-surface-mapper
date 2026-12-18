package io.attacksurfacemapper.fixture;

import io.attacksurfacemapper.domain.Header;
import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.domain.Origin;
import io.attacksurfacemapper.domain.Provenance;
import io.attacksurfacemapper.domain.RequestData;
import io.attacksurfacemapper.domain.ResponseData;
import io.attacksurfacemapper.domain.ResponseState;
import io.attacksurfacemapper.domain.ToolKind;
import io.attacksurfacemapper.graph.IngestConfig;
import io.attacksurfacemapper.graph.Ingestor;
import io.attacksurfacemapper.model.ProjectModel;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/** Synthetic traffic builder for tests. All hosts are .test names; no real targets. */
public final class Fx {
    public static final Origin APP = Origin.of("https", "app.acme.test", 443);
    public static final Origin APP_8443 = Origin.of("https", "app.acme.test", 8443);
    public static final Origin APP_HTTP = Origin.of("http", "app.acme.test", 80);
    public static final Origin CDN = Origin.of("https", "cdn.acme.test", 443);
    public static final Origin OUT = Origin.of("https", "tracker.example.test", 443);
    public static final Instant T0 = Instant.parse("2026-12-01T10:00:00Z");

    private Fx() {}

    public static final class B {
        Origin origin = APP;
        String method = "GET";
        String target = "/";
        final List<Header> reqHeaders = new ArrayList<>();
        byte[] reqBody;
        Integer status = 200;
        final List<Header> respHeaders = new ArrayList<>();
        byte[] respBody;
        long timeMs;
        ToolKind tool = ToolKind.PROXY;
        Provenance provenance = Provenance.LIVE;
        String session;
        String role;

        public B origin(Origin o) { origin = o; return this; }
        public B method(String m) { method = m; return this; }
        public B target(String t) { target = t; return this; }
        public B header(String n, String v) { reqHeaders.add(new Header(n, v)); return this; }
        public B body(String ct, String b) { reqHeaders.add(new Header("Content-Type", ct)); reqBody = b.getBytes(StandardCharsets.UTF_8); return this; }
        public B status(Integer s) { status = s; return this; }
        public B respHeader(String n, String v) { respHeaders.add(new Header(n, v)); return this; }
        public B respBody(String ct, String b) { respHeaders.add(new Header("Content-Type", ct)); respBody = b.getBytes(StandardCharsets.UTF_8); return this; }
        public B at(long ms) { timeMs = ms; return this; }
        public B tool(ToolKind t) { tool = t; return this; }
        public B provenance(Provenance p) { provenance = p; return this; }
        public B session(String s) { session = s; return this; }
        public B role(String r) { role = r; return this; }

        public HttpRecord build() {
            Instant t = T0.plusMillis(timeMs);
            RequestData req = new RequestData(origin, method, target, "HTTP/1.1", reqHeaders, reqBody,
                    reqBody == null ? 0 : reqBody.length, t);
            ResponseData resp = status == null ? null : new ResponseData(status, "", respHeaders, respBody,
                    respBody == null ? 0 : respBody.length, t.plusMillis(20));
            ResponseState st = status == null ? ResponseState.PENDING : ResponseState.RECEIVED;
            return new HttpRecord(provenance, provenance == Provenance.LIVE ? tool : null, req, resp, st, null, null, session, role);
        }
    }

    public static B get(String target) { return new B().target(target); }
    public static B req(String method, String target) { return new B().method(method).target(target); }

    public static Ingestor ingestor(ProjectModel model) {
        return ingestor(model, IngestConfig.defaults((o, t) -> o.host().endsWith("acme.test")));
    }

    public static Ingestor ingestor(ProjectModel model, IngestConfig cfg) {
        return new Ingestor(model, () -> cfg, new AtomicLong());
    }

    /** The regression flow set named in the specification. */
    public static List<HttpRecord> regressionFlows() {
        List<HttpRecord> out = new ArrayList<>();
        long t = 0;
        out.add(get("/home").respBody("text/html", "<a href=\"/home/rooms/17\">r</a><a href=/home/floors>f</a><form method=post action=\"/account/login\"></form>").at(t += 100).build());
        out.add(get("/home/rooms/17").header("Referer", "https://app.acme.test/home").respBody("application/json", "{\"id\":17,\"name\":\"A\"}").at(t += 100).build());
        out.add(get("/home/rooms/203").header("Referer", "https://app.acme.test/home").respBody("application/json", "{\"id\":203,\"name\":\"B\"}").at(t += 100).build());
        out.add(req("PATCH", "/home/rooms/17").body("application/json", "{\"name\":\"C\"}").respBody("application/json", "{}").at(t += 100).build());
        out.add(get("/home/floors").at(t += 100).build());
        out.add(get("/account/login").respBody("text/html", "<form method=\"POST\" action=\"/account/login\">").at(t += 100).build());
        out.add(req("POST", "/account/login").body("application/x-www-form-urlencoded", "user=alice&password=hunter2")
                .status(302).respHeader("Location", "/account/profile").respHeader("Set-Cookie", "sid=abc").at(t += 100).build());
        out.add(get("/account/profile").header("Cookie", "sid=abc; theme=dark").respBody("text/html", "<p>hi</p>").at(t += 100).build());
        out.add(get("/api/v1/users/42").respBody("application/json", "{\"id\":42,\"email\":\"x@acme.test\"}").at(t += 100).build());
        out.add(req("POST", "/api/v1/orders").body("application/json", "{\"items\":[{\"sku\":\"A1\",\"qty\":2}],\"coupon\":null}").status(201).at(t += 100).build());
        out.add(req("POST", "/api/v2/orders").body("application/json", "{\"items\":[]}").status(201).at(t += 100).build());
        out.add(req("POST", "/api/graphql").body("application/json", "{\"operationName\":\"getUser\",\"query\":\"query getUser($id:ID!){user(id:$id){id}}\",\"variables\":{\"id\":\"42\"}}").respBody("application/json", "{\"data\":{}}").at(t += 100).build());
        out.add(req("POST", "/api/graphql").body("application/json", "{\"query\":\"mutation renameRoom{renameRoom(id:1){id}}\"}").respBody("application/json", "{\"data\":{}}").at(t += 100).build());
        out.add(req("POST", "/api/graphql").body("application/json", "{\"query\":\"{ me { id } }\"}").respBody("application/json", "{\"data\":{}}").at(t += 100).build());
        out.add(get("/home").origin(APP_HTTP).status(301).respHeader("Location", "https://app.acme.test/home").at(t += 100).build());
        out.add(get("/admin/").origin(APP_8443).respBody("text/html", "<p>admin</p>").at(t += 100).build());
        out.add(get("/static/app.js").origin(CDN).respBody("application/javascript", "1").at(t += 5).build());
        out.add(get("/static/logo.png").origin(CDN).respBody("image/png", "x").at(t += 5).build());
        out.add(get("/api/v1/users/42").status(null).at(t += 100).build()); // request never answered
        return out;
    }
}
