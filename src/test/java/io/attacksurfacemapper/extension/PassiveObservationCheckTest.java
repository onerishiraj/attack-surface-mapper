package io.attacksurfacemapper.extension;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.internal.MontoyaObjectFactory;
import burp.api.montoya.internal.ObjectFactoryLocator;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import io.attacksurfacemapper.capture.burp.FakeBurp;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The Professional scanner integration raises the overlapping observations as Burp issues, safely and without values. */
class PassiveObservationCheckTest {
    record Issue(String name, String detail, String remediation, String baseUrl, AuditIssueSeverity severity,
                 AuditIssueConfidence confidence, String background) {}

    MontoyaObjectFactory saved;
    final List<Issue> created = new ArrayList<>();

    @BeforeEach
    @SuppressWarnings("unchecked")
    void fakeFactory() {
        saved = ObjectFactoryLocator.FACTORY;
        ObjectFactoryLocator.FACTORY = FakeBurp.fake(MontoyaObjectFactory.class, Map.of(
                "auditIssue", a -> {
                    Issue i = new Issue((String) a[0], (String) a[1], (String) a[2], (String) a[3], (AuditIssueSeverity) a[4],
                            (AuditIssueConfidence) a[5], (String) a[6]);
                    created.add(i);
                    return issue(i);
                },
                "auditResult", a -> {
                    List<AuditIssue> list = a[0] instanceof List<?> l ? (List<AuditIssue>) l : List.of((AuditIssue[]) a[0]);
                    return FakeBurp.fake(AuditResult.class, Map.of("auditIssues", x -> list));
                }));
    }

    @AfterEach
    void restore() {
        ObjectFactoryLocator.FACTORY = saved;
    }

    static AuditIssue issue(Issue i) {
        return FakeBurp.fake(AuditIssue.class, Map.of("name", a -> i.name(), "baseUrl", a -> i.baseUrl(), "detail", a -> i.detail()));
    }

    static HttpRequestResponse message(String url, String requestHeaders, String responseHead, String body) {
        boolean https = url.startsWith("https");
        String rest = url.substring(url.indexOf("://") + 3);
        String host = rest.contains("/") ? rest.substring(0, rest.indexOf('/')) : rest;
        String target = rest.contains("/") ? rest.substring(rest.indexOf('/')) : "/";
        String path = target.contains("?") ? target.substring(0, target.indexOf('?')) : target;
        byte[] rq = ("GET " + target + " HTTP/1.1\r\nHost: " + host + "\r\n" + requestHeaders + "\r\n").getBytes(StandardCharsets.ISO_8859_1);
        Map<String, Function<Object[], Object>> req = new HashMap<>(Map.of(
                "toByteArray", a -> FakeBurp.bytes(rq), "bodyOffset", a -> rq.length, "path", a -> target, "pathWithoutQuery", a -> path,
                "method", a -> "GET", "url", a -> url, "body", a -> FakeBurp.bytes(new byte[0])));
        HttpRequest request = FakeBurp.fake(HttpRequest.class, req);
        String head = responseHead + "Content-Length: " + body.length() + "\r\n\r\n";
        byte[] rs = (head + body).getBytes(StandardCharsets.ISO_8859_1);
        HttpResponse response = FakeBurp.fake(HttpResponse.class, Map.of(
                "toByteArray", a -> FakeBurp.bytes(rs), "bodyOffset", a -> head.length(),
                "body", a -> FakeBurp.bytes(body.getBytes(StandardCharsets.ISO_8859_1))));
        return FakeBurp.fake(HttpRequestResponse.class, Map.of(
                "httpService", a -> FakeBurp.service(host, https ? 443 : 80, https),
                "request", a -> request, "response", a -> response, "hasResponse", a -> true));
    }

    @Test
    void raisesOverlappingObservationsAsEscapedIssuesWithoutValues() {
        HttpRequestResponse rr = message("https://app.acme.test/account/profile?session_token=SECRETVALUE123&page=2",
                "Cookie: sid=abc\r\n",
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nServer: Apache/2.4.49 <script>\r\n"
                        + "Set-Cookie: sessionid=TOPSECRETCOOKIE; Path=/\r\n",
                "<html><body>Welcome</body></html>");
        AuditResult r = new PassiveObservationCheck().doCheck(rr);
        assertNotNull(r);
        Map<String, Issue> byName = new HashMap<>();
        for (Issue i : created) byName.put(i.name(), i);
        assertTrue(byName.containsKey("Session cookie attributes"), byName.keySet().toString());
        assertTrue(byName.containsKey("Missing browser security headers"), byName.keySet().toString());
        assertTrue(byName.containsKey("Software version disclosure"), byName.keySet().toString());
        assertTrue(byName.containsKey("Sensitive data in the URL"), byName.keySet().toString());
        for (Issue i : created) {
            String all = i.name() + i.detail() + i.remediation() + i.baseUrl() + i.background();
            assertFalse(all.contains("SECRETVALUE123"), "no parameter values: " + i);
            assertFalse(all.contains("TOPSECRETCOOKIE"), "no cookie values: " + i);
            assertFalse(all.contains("<script>"), "HTML escaped: " + i);
            assertFalse(i.baseUrl().contains("?"), "no query string in the issue URL: " + i.baseUrl());
            assertTrue(PassiveObservationCheck.RULES.containsKey(ruleFor(i.name())), "only the overlapping rules: " + i.name());
        }
        assertEquals("https://app.acme.test/", byName.get("Missing browser security headers").baseUrl(), "site-wide: once per origin");
        assertEquals("https://app.acme.test/account/profile", byName.get("Session cookie attributes").baseUrl());
        assertTrue(byName.get("Software version disclosure").detail().contains("&lt;script&gt;"));
        assertEquals(AuditIssueSeverity.INFORMATION, byName.get("Missing browser security headers").severity());
    }

    static String ruleFor(String title) {
        return io.attacksurfacemapper.security.ScenarioEngine.RULES.stream().filter(r -> r.title().equals(title)).findFirst().orElseThrow().id();
    }

    @Test
    void consolidatesSameIssueOnSameUrlOnly() {
        PassiveObservationCheck c = new PassiveObservationCheck();
        AuditIssue a = issue(new Issue("X", "", "", "https://h/", null, null, ""));
        AuditIssue same = issue(new Issue("X", "", "", "https://h/", null, null, ""));
        AuditIssue other = issue(new Issue("X", "", "", "https://h/other", null, null, ""));
        assertEquals(ConsolidationAction.KEEP_EXISTING, c.consolidateIssues(a, same));
        assertEquals(ConsolidationAction.KEEP_BOTH, c.consolidateIssues(a, other));
    }

    @Test
    void cleanMessagesAndBrokenMessagesRaiseNothing() {
        HttpRequestResponse clean = message("https://app.acme.test/api/v1/items", "",
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n", "[]");
        new PassiveObservationCheck().doCheck(clean);
        assertTrue(created.isEmpty(), "nothing to report on a plain JSON response: " + created);
        HttpRequestResponse broken = FakeBurp.fake(HttpRequestResponse.class, Map.of(
                "request", a -> { throw new IllegalStateException("unreadable"); }, "hasResponse", a -> true));
        AuditResult r = new PassiveObservationCheck().doCheck(broken);
        assertTrue(r.auditIssues().isEmpty(), "a failing message never breaks Burp's scanner");
    }
}
