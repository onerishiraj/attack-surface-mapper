package io.attacksurfacemapper.security;

import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.model.SecurityFacts;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecurityAnalysisTest {
    static final String SECRET_COOKIE = "s3cr3t-SESSION-value";

    static String jwt(String header, String claims) {
        Base64.Encoder b = Base64.getUrlEncoder().withoutPadding();
        return b.encodeToString(header.getBytes(StandardCharsets.UTF_8)) + "." + b.encodeToString(claims.getBytes(StandardCharsets.UTF_8)) + ".c2lnbmF0dXJl";
    }

    static ProjectModel ingest(HttpRecord... recs) {
        ProjectModel m = new ProjectModel();
        Fx.ingestor(m).ingest(List.of(recs));
        return m;
    }

    static Endpoint ep(ProjectModel m, String method, String template) {
        return m.read(() -> m.endpoints().stream().filter(e -> e.method().equals(method) && e.template().equals(template)).findFirst().orElseThrow());
    }

    static Set<String> rules(ProjectModel m, Endpoint e) {
        return m.read(() -> ScenarioEngine.evaluate(m, e).stream().map(Scenario::ruleId).collect(Collectors.toSet()));
    }

    static Scenario scenario(ProjectModel m, Endpoint e, String rule) {
        return m.read(() -> ScenarioEngine.evaluate(m, e).stream().filter(s -> s.ruleId().equals(rule)).findFirst().orElse(null));
    }

    @Test
    void jwtIsDecodedWithoutKeepingSecrets() {
        String t = jwt("{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}", "{\"sub\":\"alice\",\"pwd\":\"hunter2\",\"iss\":\"https://idp.test\",\"iat\":1000,\"exp\":200000}");
        SecurityFacts.JwtFacts j = JwtInspector.inspect(t);
        assertNotNull(j);
        assertEquals("HS256", j.alg());
        assertTrue(j.kid());
        assertTrue(j.hasExp());
        assertEquals(199000L, j.maxLifetimeSeconds());
        assertEquals(Set.of("exp", "iat", "iss", "pwd", "sub"), j.claims());
        assertFalse(j.toString().contains("hunter2"), "claim values are not kept");
        assertFalse(j.toString().contains("alice"));
        assertNull(JwtInspector.inspect("eyJhbGciOi.not-base64!.x"), "garbage is ignored");
        assertNull(JwtInspector.inspect("a.b"));
    }

    @Test
    void setCookieFlagsAreParsed() {
        var p = CookieFlagsParser.parse("sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600");
        assertEquals("sid", p.name());
        assertTrue(p.flags().secure() && p.flags().httpOnly() && p.flags().persistent() && p.flags().sessionLike());
        assertEquals("Lax", p.flags().sameSite());
        var theme = CookieFlagsParser.parse("theme=dark");
        assertFalse(theme.flags().sessionLike());
        assertFalse(CookieFlagsParser.parse("sid=; Max-Age=0").flags().sessionLike(), "deletion is not a session cookie");
        assertNull(CookieFlagsParser.parse("garbage"));
    }

    @Test
    void factsDescribeCredentialsCookiesHeadersAndNeverStoreValues() {
        String token = jwt("{\"alg\":\"none\"}", "{\"sub\":\"1\"}");
        ProjectModel m = ingest(
                Fx.req("POST", "/account/login").body("application/x-www-form-urlencoded", "username=alice&password=CANARY-pw")
                        .status(302).respHeader("Set-Cookie", "sid=" + SECRET_COOKIE + "; Path=/").respHeader("Location", "/home").build(),
                Fx.get("/api/me").header("Authorization", "Bearer " + token).header("Cookie", "sid=" + SECRET_COOKIE + "; theme=dark")
                        .respHeader("Server", "nginx/1.18.0").respBody("application/json", "{\"email\":\"a@b.test\",\"role\":\"user\"}").build(),
                Fx.get("/api/me").respBody("application/json", "{\"email\":\"a@b.test\"}").build());
        SecurityFacts login = ep(m, "POST", "/account/login").security();
        assertTrue(login.issuesTokens());
        assertTrue(login.setCookies().containsKey("sid"));
        assertFalse(login.setCookies().get("sid").httpOnly());
        SecurityFacts me = ep(m, "GET", "/api/me").security();
        assertEquals(2, me.requests());
        assertEquals(1, me.requestsWithCredentials());
        assertEquals(1, me.unauthenticatedSuccess());
        assertTrue(me.credentials().containsAll(Set.of("Bearer", "Cookie: sid")), me.credentials().toString());
        assertFalse(me.credentials().contains("Cookie: theme"), "non-session cookies are not credentials");
        assertEquals("none", me.jwts().get("Authorization").alg());
        assertEquals("nginx/1.18.0", me.headerValues().get("server"));
        String json = io.attacksurfacemapper.util.Json.MAPPER.valueToTree(m.read(() -> List.copyOf(m.endpoints()))).toString();
        assertFalse(json.contains(SECRET_COOKIE), "no cookie value in the stored model");
        assertFalse(json.contains("CANARY-pw"));
        assertFalse(json.contains(token), "no token in the stored model");
    }

    @Test
    void accessControlRulesFireOnObjectIdsRolesAndMissingCredentials() {
        ProjectModel m = ingest(
                Fx.get("/api/v1/users/7").header("Cookie", "sid=a").role("role-user").respBody("application/json", "{\"id\":7,\"email\":\"x@y.test\",\"passwordHash\":\"x\"}").build(),
                Fx.get("/api/v1/users/8").header("Cookie", "sid=b").role("role-admin").respBody("application/json", "{\"id\":8}").build(),
                Fx.get("/admin/users").role("role-admin").header("Cookie", "sid=b").status(200).build(),
                Fx.get("/admin/users").role("role-user").header("Cookie", "sid=a").status(403).build(),
                Fx.get("/admin/export").status(200).respBody("text/csv", "a,b").build(),
                Fx.get("/home/floors").respBody("application/json", "[]").build());
        Endpoint user = ep(m, "GET", "/api/v1/users/{id}");
        Scenario bola = scenario(m, user, "bola");
        assertNotNull(bola);
        assertEquals(Scenario.Confidence.HIGH, bola.confidence(), "credentials + two roles");
        assertEquals(Scenario.Owasp.A01, bola.owasp());
        assertTrue(bola.api().startsWith("API1:2023"));
        assertEquals("authz", bola.categoryId());
        assertTrue(rules(m, user).contains("excessive-data"), "passwordHash exposed");
        assertTrue(rules(m, user).contains("method-tamper"));
        assertTrue(rules(m, ep(m, "GET", "/admin/users")).containsAll(Set.of("bfla", "role-diff")));
        Scenario exp = scenario(m, ep(m, "GET", "/admin/export"), "bfla");
        assertEquals(Scenario.Confidence.HIGH, exp.confidence(), "privileged path answered without credentials");
        assertFalse(rules(m, ep(m, "GET", "/home/floors")).contains("bola"), "no ids, no BOLA");
        assertFalse(rules(m, ep(m, "GET", "/home/floors")).contains("role-diff"));
        ProjectModel noAuth = ingest(Fx.get("/account/profile").respBody("application/json", "{\"email\":\"a@b.test\"}").build());
        assertFalse(rules(noAuth, ep(noAuth, "GET", "/account/profile")).contains("unauth-access"),
                "an app with no credentials anywhere gives no 'reachable without credentials' noise");
        ProjectModel mixed = ingest(Fx.get("/account/profile").header("Cookie", "sid=a").respBody("application/json", "{\"email\":\"a@b.test\"}").build(),
                Fx.get("/account/profile").respBody("application/json", "{\"email\":\"a@b.test\"}").build());
        assertEquals(Scenario.Confidence.HIGH, scenario(mixed, ep(mixed, "GET", "/account/profile"), "unauth-access").confidence());
    }

    @Test
    void inputRulesFireOnNamedParametersReflectionAndErrors() {
        ProjectModel m = ingest(
                Fx.get("/search?q=marker1234&sort=name").respBody("text/html", "<p>Results for marker1234</p>").build(),
                Fx.get("/report?file=a.pdf&url=https://x.test/a").respBody("text/plain", "ok").build(),
                Fx.req("POST", "/tools/ping").body("application/json", "{\"host\":\"10.0.0.1\"}").respBody("application/json",
                        "{\"error\":\"You have an error in your SQL syntax; check the manual that corresponds to your MySQL server\"}").build(),
                Fx.get("/login?next=/home").status(302).respHeader("Location", "/home").build(),
                Fx.req("POST", "/upload").body("multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nhi\r\n--x--").build(),
                Fx.get("/home/floors").respBody("application/json", "[]").build());
        Endpoint search = ep(m, "GET", "/search");
        assertTrue(search.security().reflectedParams().contains("q"));
        assertFalse(search.security().reflectedParams().contains("sort"), "'name' does not appear in the body");
        assertEquals(Scenario.Confidence.HIGH, scenario(m, search, "xss-reflected").confidence());
        assertTrue(rules(m, search).contains("injection"));
        assertTrue(rules(m, ep(m, "GET", "/report")).containsAll(Set.of("path-traversal", "ssrf")));
        Endpoint ping = ep(m, "POST", "/tools/ping");
        assertTrue(ping.security().errorSignatures().contains("SQL error"));
        assertTrue(rules(m, ping).containsAll(Set.of("os-command", "error-disclosure")));
        assertEquals(Scenario.Confidence.HIGH, scenario(m, ping, "injection").confidence());
        assertTrue(rules(m, ep(m, "GET", "/login")).contains("open-redirect"));
        assertTrue(rules(m, ep(m, "POST", "/upload")).contains("file-upload"));
        Set<String> plain = rules(m, ep(m, "GET", "/home/floors"));
        assertFalse(plain.contains("xss-reflected") || plain.contains("injection") || plain.contains("ssrf"), plain.toString());
    }

    @Test
    void sessionRulesCsrfCorsJwtCookiesAndCleartext() {
        String weak = jwt("{\"alg\":\"HS256\"}", "{\"sub\":\"1\"}");
        ProjectModel m = ingest(
                Fx.req("POST", "/account/email").header("Cookie", "sid=a").body("application/x-www-form-urlencoded", "email=a@b.test").status(302).build(),
                Fx.req("POST", "/account/name").header("Cookie", "sid=a").body("application/x-www-form-urlencoded", "name=x&csrf_token=abc").status(302).build(),
                Fx.get("/api/data").header("Authorization", "Bearer " + weak).header("Origin", "https://evil.test")
                        .respHeader("Access-Control-Allow-Origin", "https://evil.test").respHeader("Access-Control-Allow-Credentials", "true")
                        .respBody("application/json", "{}").build(),
                Fx.req("POST", "/session").origin(Fx.APP_HTTP).body("application/json", "{\"user\":\"a\"}").respHeader("Set-Cookie", "session=x; Path=/")
                        .respBody("application/json", "{\"access_token\":\"t\"}").build());
        assertEquals(Scenario.Confidence.HIGH, scenario(m, ep(m, "POST", "/account/email"), "csrf").confidence());
        assertEquals(Scenario.Confidence.LOW, scenario(m, ep(m, "POST", "/account/name"), "csrf").confidence(), "token seen lowers it");
        Endpoint data = ep(m, "GET", "/api/data");
        assertEquals(Scenario.Confidence.HIGH, scenario(m, data, "cors").confidence());
        assertEquals(Scenario.Confidence.HIGH, scenario(m, data, "jwt").confidence(), "no exp claim");
        assertFalse(rules(m, data).contains("csrf"), "bearer auth is not CSRF-able");
        Endpoint session = ep(m, "POST", "/session");
        assertTrue(rules(m, session).containsAll(Set.of("cookie-flags", "cleartext", "auth-abuse")), rules(m, session).toString());
    }

    @Test
    void dismissedScenariosAreFilteredAndPersistedOnTheAnnotation() {
        ProjectModel m = ingest(Fx.get("/api/v1/users/7").header("Cookie", "sid=a").respBody("application/json", "{\"id\":7}").build());
        Endpoint e = ep(m, "GET", "/api/v1/users/{id}");
        int all = m.read(() -> ScenarioEngine.evaluateAll(m, false).size());
        m.write(() -> m.putAnnotation(m.annotation(e.id()).withDismissed("bola", true)));
        assertEquals(all - 1, m.read(() -> ScenarioEngine.evaluateAll(m, false).size()));
        assertEquals(all, m.read(() -> ScenarioEngine.evaluateAll(m, true).size()));
        assertFalse(m.read(() -> m.annotation(e.id()).isEmpty()));
        m.write(() -> m.putAnnotation(m.annotation(e.id()).withDismissed("bola", false)));
        assertEquals(all, m.read(() -> ScenarioEngine.evaluateAll(m, false).size()));
    }

    @Test
    void everyRuleMapsToAChecklistCategoryAndOwaspCategory() {
        Set<String> cats = io.attacksurfacemapper.assessment.Defaults.checklist().stream().map(io.attacksurfacemapper.assessment.TestCategory::id).collect(Collectors.toSet());
        for (ScenarioEngine.Rule r : ScenarioEngine.RULES) {
            assertTrue(cats.contains(r.categoryId()), r.id() + " → " + r.categoryId());
            assertNotNull(r.owasp());
        }
        assertEquals(ScenarioEngine.RULES.size(), ScenarioEngine.RULES.stream().map(ScenarioEngine.Rule::id).distinct().count());
    }
}
