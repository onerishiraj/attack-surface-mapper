package io.attacksurfacemapper.domain;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class OperationAndParamTest {
    final OperationDetector d = OperationDetector.defaults();

    Operation op(String method, String target, String ct, String body) {
        return d.detect(method, UrlParts.parseTarget(target), ct == null ? List.of() : List.of(new Header("Content-Type", ct)),
                body == null ? null : body.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void graphqlOperationsAreSplitWithoutFalseMerging() {
        Operation named = op("POST", "/api/graphql", "application/json", "{\"operationName\":\"getUser\",\"query\":\"query getUser{u{id}}\"}");
        assertEquals("gql:query getUser", named.key());
        Operation mutation = op("POST", "/api/graphql", "application/json", "{\"query\":\"mutation rename { x }\"}");
        assertEquals("gql:mutation rename", mutation.key());
        Operation anonA = op("POST", "/api/graphql", "application/json", "{\"query\":\"{ me { id } }\"}");
        Operation anonB = op("POST", "/api/graphql", "application/json", "{\"query\":\"{ rooms { id } }\"}");
        assertTrue(anonA.key().contains("anonymous#"));
        assertNotEquals(anonA.key(), anonB.key());
        assertEquals(anonA.key(), op("POST", "/api/graphql", "application/json", "{\"query\":\"{  me {   id } }\"}").key());
        Operation batch = op("POST", "/api/graphql", "application/json", "[{\"query\":\"query a{x}\"},{\"query\":\"query b{y}\"}]");
        assertTrue(batch.key().startsWith("gql:batch[2]#"));
        Operation get = op("GET", "/graphql?query=query%20list%7Bx%7D", null, null);
        assertEquals("gql:query list", get.key());
    }

    @Test
    void soapAndQueryRoutedActions() {
        Operation soap = d.detect("POST", UrlParts.parseTarget("/ws"), List.of(new Header("SOAPAction", "\"urn:svc#GetBalance\"")), null);
        assertEquals("GetBalance", soap.label());
        Operation body = op("POST", "/ws", "text/xml", "<soap:Envelope xmlns:soap=\"x\"><soap:Body><m:Transfer xmlns:m=\"y\"/></soap:Body></soap:Envelope>");
        assertEquals("soap:Transfer", body.key());
        assertEquals("action:action=delete", op("GET", "/index.php?action=delete&id=4", null, null).key());
        assertEquals("action:cmd=save", op("POST", "/index.php", "application/x-www-form-urlencoded", "cmd=save&x=1").key());
        assertNull(op("GET", "/index.php?page=2", null, null), "pagination must not split endpoints");
        assertNull(op("GET", "/index.php?action=123", null, null), "numeric routing values are ids, not actions");
    }

    @Test
    void parametersAreInventoriedAndSecretsNeverSampled() {
        ParamExtractor px = new ParamExtractor(true);
        Normalizer n = new Normalizer(Normalizer.Settings.defaults());
        Origin o = Origin.of("https", "a.test", 443);
        UrlParts url = UrlParts.parseTarget("/users/42/rooms/7?expand=1&api_key=SECRET");
        List<Header> h = List.of(new Header("Cookie", "sid=abc123; theme=dark"), new Header("Authorization", "Bearer x"),
                new Header("X-Tenant", "t1"), new Header("Content-Type", "application/json"));
        byte[] body = "{\"user\":{\"name\":\"a\",\"password\":\"p\",\"tags\":[\"x\"]},\"n\":3}".getBytes(StandardCharsets.UTF_8);
        List<ParamObservation> ps = px.extract(n.normalize(o, url.path()), url, h, body, null);
        assertTrue(ps.stream().anyMatch(p -> p.key().equals("PATH:id")));
        assertTrue(ps.stream().anyMatch(p -> p.key().equals("PATH:id2")));
        ParamObservation apiKey = find(ps, "QUERY:api_key");
        assertTrue(apiKey.sensitive());
        assertNull(apiKey.sample());
        assertNull(find(ps, "COOKIE:sid").sample());
        assertEquals("dark", find(ps, "COOKIE:theme").sample());
        assertTrue(find(ps, "HEADER:Authorization").sensitive());
        assertEquals("t1", find(ps, "HEADER:X-Tenant").sample());
        assertNull(find(ps, "JSON:user.password").sample());
        assertEquals("number", find(ps, "JSON:n").type());
        assertNotNull(find(ps, "JSON:user.tags[]"));
        assertTrue(ps.stream().noneMatch(p -> "SECRET".equals(p.sample()) || "abc123".equals(p.sample()) || "p".equals(p.sample())));
    }

    @Test
    void xmlBodiesWithDoctypeAreNotParsed() {
        ParamExtractor px = new ParamExtractor(true);
        UrlParts url = UrlParts.parseTarget("/x");
        String xxe = "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><r><a>&e;</a></r>";
        List<ParamObservation> ps = px.extract(new RouteTemplate("/x", List.of(), false), url,
                List.of(new Header("Content-Type", "application/xml")), xxe.getBytes(StandardCharsets.UTF_8), null);
        assertTrue(ps.stream().noneMatch(p -> p.location() == ParamLocation.XML));
        List<ParamObservation> ok = px.extract(new RouteTemplate("/x", List.of(), false), url,
                List.of(new Header("Content-Type", "application/xml")), "<r><a>1</a><b><c>x</c></b></r>".getBytes(StandardCharsets.UTF_8), null);
        assertTrue(ok.stream().anyMatch(p -> p.name().equals("r/b/c")));
    }

    @Test
    void sensitiveNameHeuristics() {
        for (String s : List.of("password", "newPassword", "api_key", "X-CSRF-Token", "sessionId", "access_token", "otp", "card_number"))
            assertTrue(Sensitive.isSensitiveName(s) || Sensitive.isSensitiveHeader(s), s);
        for (String s : List.of("page", "sort", "name", "footprint", "description", "id"))
            assertFalse(Sensitive.isSensitiveName(s), s);
    }

    static ParamObservation find(List<ParamObservation> ps, String key) {
        return ps.stream().filter(p -> p.key().equals(key)).findFirst().orElseThrow(() -> new AssertionError("missing " + key + " in " + ps));
    }
}
