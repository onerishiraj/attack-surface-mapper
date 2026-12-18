package io.attacksurfacemapper.capture.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.proxy.ProxyHistoryFilter;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.sitemap.SiteMapFilter;
import burp.api.montoya.sitemap.SiteMapNode;
import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.capture.HistorySource;
import io.attacksurfacemapper.capture.ImportProgress;
import io.attacksurfacemapper.capture.RecordImporter;
import io.attacksurfacemapper.domain.ScopeCheck;
import io.attacksurfacemapper.settings.Prefs;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import static io.attacksurfacemapper.capture.burp.FakeBurp.fake;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The Burp import streams: every item is handled inside Burp's filter callback, the callback never keeps an item, and
 * the unfiltered (fully materialising) history()/requestResponses() calls are never used.
 */
class BurpImporterTest {
    @TempDir
    Path home;
    MapperApp app;

    /** What the fake Burp returned to the importer from each filtered call (should always be empty). */
    final List<Integer> returnedSizes = new ArrayList<>();
    int callbacks;

    @AfterEach
    void tearDown() {
        if (app != null) app.close();
    }

    ProxyHttpRequestResponse proxyItem(int id, String host, String path, boolean broken) {
        return fake(ProxyHttpRequestResponse.class, Map.of(
                "httpService", a -> { if (broken) throw new IllegalStateException("unreadable item"); return FakeBurp.service(host, 443, true); },
                "finalRequest", a -> FakeBurp.request("GET", path, host),
                "hasResponse", a -> true,
                "response", a -> FakeBurp.response("{\"id\":" + id + "}"),
                "time", a -> ZonedDateTime.parse("2026-12-01T10:00:00Z"),
                "id", a -> id));
    }

    SiteMapNode siteItem(String host, String path, boolean withResponse) {
        HttpRequestResponse rr = fake(HttpRequestResponse.class, Map.of(
                "httpService", a -> FakeBurp.service(host, 443, true),
                "request", a -> FakeBurp.request("GET", path, host),
                "hasResponse", a -> withResponse,
                "response", a -> withResponse ? FakeBurp.response("[]") : null));
        return fake(SiteMapNode.class, Map.of("requestResponse", a -> rr, "url", a -> "https://" + host + path));
    }

    MontoyaApi api(List<ProxyHttpRequestResponse> history, List<SiteMapNode> site) {
        Function<Object[], Object> noUnfiltered = a -> { throw new AssertionError("unfiltered call materialises everything"); };
        var proxy = fake(burp.api.montoya.proxy.Proxy.class, Map.of("history", a -> {
            if (a == null || a.length == 0) return noUnfiltered.apply(a);
            List<ProxyHttpRequestResponse> kept = new ArrayList<>();
            for (ProxyHttpRequestResponse p : history) { callbacks++; if (((ProxyHistoryFilter) a[0]).matches(p)) kept.add(p); }
            returnedSizes.add(kept.size());
            return kept;
        }));
        var siteMap = fake(burp.api.montoya.sitemap.SiteMap.class, Map.of("requestResponses", a -> {
            if (a == null || a.length == 0) return noUnfiltered.apply(a);
            List<HttpRequestResponse> kept = new ArrayList<>();
            for (SiteMapNode n : site) { callbacks++; if (((SiteMapFilter) a[0]).matches(n)) kept.add(n.requestResponse()); }
            returnedSizes.add(kept.size());
            return kept;
        }, "issues", a -> List.of()));
        return fake(MontoyaApi.class, Map.of("proxy", a -> proxy, "siteMap", a -> siteMap));
    }

    @Test
    void streamsInScopeItemsAndRetainsNothing() throws Exception {
        app = new MapperApp(home, new Prefs.Memory(), url -> true);
        app.openInitial();
        List<ProxyHttpRequestResponse> history = new ArrayList<>();
        for (int i = 0; i < 450; i++) history.add(proxyItem(i, "app.acme.test", "/api/v1/items/" + i, false));
        history.add(proxyItem(999, "tracker.example.test", "/collect", false)); // out of scope
        history.add(proxyItem(1000, "app.acme.test", "/x", true));            // unreadable: skipped, import continues
        List<SiteMapNode> site = List.of(siteItem("app.acme.test", "/home", true), siteItem("app.acme.test", "/about", false),
                siteItem("tracker.example.test", "/pixel", true));
        ScopeCheck scope = (o, t) -> o.host().equals("app.acme.test");
        BurpImporter imp = new BurpImporter(api(history, site));

        HistorySource.Preview pv = imp.preview(scope, 64 * 1024);
        assertEquals(452, pv.proxyTotal(), "every item is seen; the unreadable one is skipped, not fatal");
        assertEquals(450, pv.proxyInScope());
        assertEquals(3, pv.siteMapTotal());
        assertEquals(2, pv.siteMapInScope());

        List<Long> seenTotals = new ArrayList<>();
        ImportProgress progress = new ImportProgress((d, t, ph) -> seenTotals.add(t));
        RecordImporter sink = app.newImporter(true);
        HistorySource.Result r = imp.run(new HistorySource.Options(true, true, false, true, 64 * 1024), sink, app.model(), scope, progress);

        assertTrue(returnedSizes.stream().allMatch(n -> n == 0), "Burp is never asked to build a result list: " + returnedSizes);
        assertTrue(seenTotals.contains(-1L), "running count while streaming");
        assertEquals(451L, r.counts().getOrDefault(RecordImporter.Outcome.ADDED, 0L), "450 proxy items + /home");
        assertEquals(1L, r.counts().getOrDefault(RecordImporter.Outcome.REFERENCE, 0L), "/about has no response");
        int endpoints = app.model().read(() -> app.model().endpointCount());
        assertTrue(endpoints >= 3, "items, /home and /about are on the map: " + endpoints);
        assertTrue(app.model().read(() -> app.model().endpoints().stream().noneMatch(e -> e.origin().host().contains("tracker"))));
    }

    @Test
    void cancelStopsWorkPromptly() throws Exception {
        app = new MapperApp(home, new Prefs.Memory(), url -> true);
        app.openInitial();
        List<ProxyHttpRequestResponse> history = new ArrayList<>();
        for (int i = 0; i < 1000; i++) history.add(proxyItem(i, "app.acme.test", "/api/v1/items/" + i, false));
        ImportProgress progress = new ImportProgress((d, t, ph) -> {});
        int[] added = {0};
        RecordImporter sink = app.newImporter(false);
        BurpImporter imp = new BurpImporter(api(history, List.of()));
        progress.cancel();
        HistorySource.Result r = imp.run(new HistorySource.Options(true, true, false, false, 4096), sink, app.model(), ScopeCheck.ALL, progress);
        assertTrue(r.cancelled());
        assertEquals(0L, r.counts().getOrDefault(RecordImporter.Outcome.ADDED, 0L) + added[0], "nothing imported after cancel");
        assertTrue(returnedSizes.stream().allMatch(n -> n == 0));
    }
}
