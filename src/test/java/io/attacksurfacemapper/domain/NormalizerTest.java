package io.attacksurfacemapper.domain;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class NormalizerTest {
    final Origin o = Origin.of("https", "app.acme.test", 443);
    final Normalizer n = new Normalizer(Normalizer.Settings.defaults());

    String t(String path) { return n.normalize(o, path).template(); }

    @Test
    void templatesIdentifiersConservatively() {
        assertEquals("/home/rooms/{id}", t("/home/rooms/17"));
        assertEquals("/api/v1/users/{uuid}", t("/api/v1/users/3f2504e0-4f89-11d3-9a0c-0305e82c3301"));
        assertEquals("/files/{hash}", t("/files/9e107d9d372bb6826bd81d3542a419d6"));
        assertEquals("/r/{token}", t("/r/aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z"));
        assertEquals("/blog/my-first-post", t("/blog/my-first-post"));
        assertEquals("/home/floors", t("/home/floors"));
    }

    @Test
    void keepsApiVersionsAndShortLeadingNumbers() {
        assertEquals("/api/v1/orders", t("/api/v1/orders"));
        assertEquals("/api/v2.1/orders", t("/api/v2.1/orders"));
        assertEquals("/api/2/orders", t("/api/2/orders"));
        assertEquals("/3/items", t("/3/items"));
        assertNotEquals(t("/api/v1/orders"), t("/api/v2/orders"));
    }

    @Test
    void preservesTrailingSlashCaseAndEncoding() {
        assertEquals("/admin/", t("/admin/"));
        assertNotEquals(t("/admin/"), t("/admin"));
        assertEquals("/Files/A%2Fb", t("/Files/A%2Fb"));
        assertNotEquals(t("/files/a%2Fb"), t("/files/a/b"));
        assertEquals("/a//b", t("/a//b"));
    }

    @Test
    void originalValuesStayRecoverable() {
        RouteTemplate r = n.normalize(o, "/home/rooms/17");
        assertEquals("17", r.segments().get(2).raw());
        assertTrue(r.segments().get(2).dynamic());
    }

    @Test
    void literalExceptionsAndProjectRules() {
        Normalizer custom = new Normalizer(Normalizer.Settings.defaults()
                .withLiteralExceptions(List.of("404", "re:20\\d\\d"))
                .withRules(List.of(
                        new PathRule("r1", "*", "/files/*/download", PathRule.Action.TEMPLATE, "/files/{name}/download", true),
                        new PathRule("r2", "app.acme.test", "/reports/**", PathRule.Action.KEEP_LITERAL, null, true))));
        assertEquals("/errors/404", custom.normalize(o, "/errors/404").template());
        assertEquals("/archive/2024", custom.normalize(o, "/archive/2024").template());
        assertEquals("/files/{name}/download", custom.normalize(o, "/files/report.pdf/download").template());
        assertEquals("/reports/2024/17", custom.normalize(o, "/reports/2024/17").template());
        assertTrue(custom.normalize(o, "/reports/2024/17").literalOverride());
        // rule scoped to another host does not apply
        assertEquals("/reports/2024/{id}", custom.normalize(Origin.of("https", "other.test", 443), "/reports/2024/17").template());
    }

    @Test
    void disabledRulesAndFingerprint() {
        Normalizer.Settings s = new Normalizer.Settings(false, true, true, true, List.of(), List.of());
        assertEquals("/home/rooms/17", new Normalizer(s).normalize(o, "/home/rooms/17").template());
        assertNotEquals(s.fingerprint(), Normalizer.Settings.defaults().fingerprint());
    }

    @Test
    void urlParsingHandlesAbsoluteFormsAndRelativeReferences() {
        assertEquals("/a/b", UrlParts.parseTarget("https://h.test:8443/a/b?x=1#frag").path());
        assertEquals("x=1", UrlParts.parseTarget("/a?x=1#frag").query());
        UrlParts.Absolute a = UrlParts.parseAbsolute("https://user:pw@App.Acme.TEST:8443/p?q");
        assertEquals("app.acme.test", a.origin().host());
        assertEquals(8443, a.origin().port());
        assertEquals("/account/profile", UrlParts.resolve(o, "/account/login", "profile").parts().path());
        assertEquals("/x", UrlParts.resolve(o, "/a/b/c", "../../x").parts().path());
        assertNull(UrlParts.resolve(o, "/", "javascript:alert(1)"));
        assertNull(UrlParts.resolve(o, "/", "mailto:a@b.test"));
        assertEquals(Origin.of("https", "cdn.test", 443), UrlParts.resolve(o, "/", "//cdn.test/x.js").origin());
        assertEquals(o, Origin.of("https", "APP.acme.test", -1));
    }
}
