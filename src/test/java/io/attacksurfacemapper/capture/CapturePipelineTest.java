package io.attacksurfacemapper.capture;

import io.attacksurfacemapper.domain.Origin;
import io.attacksurfacemapper.domain.ScopeCheck;
import io.attacksurfacemapper.domain.ToolKind;
import io.attacksurfacemapper.fixture.Fx;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.ProjectModel;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class CapturePipelineTest {
    final ProjectModel model = new ProjectModel();
    final AtomicReference<CaptureSettings> settings = new AtomicReference<>(CaptureSettings.defaults());
    CapturePipeline pipe;

    @AfterEach
    void close() {
        if (pipe != null) pipe.close();
    }

    static byte[] b(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    CaptureEvent.Request rq(int id, String raw) {
        return new CaptureEvent.Request(id, ToolKind.PROXY, Instant.now(), System.nanoTime(), Fx.APP, b(raw), -1, false);
    }

    CaptureEvent.Response rs(int id, String raw) {
        return new CaptureEvent.Response(id, ToolKind.PROXY, Instant.now(), System.nanoTime(), b(raw), -1);
    }

    Endpoint only() {
        return model.read(() -> model.endpoints().iterator().next());
    }

    void waitFor(java.util.function.BooleanSupplier c) throws InterruptedException {
        long end = System.currentTimeMillis() + 5000;
        while (!c.getAsBoolean() && System.currentTimeMillis() < end) Thread.sleep(20);
        assertTrue(c.getAsBoolean(), "condition not reached");
    }

    @Test
    void correlatesRequestAndResponseAcrossBatches() throws Exception {
        pipe = new CapturePipeline(Fx.ingestor(model), settings::get, new DedupIndex());
        pipe.offer(rq(7, "GET /home/rooms/5 HTTP/1.1\r\nHost: app.acme.test\r\n\r\n"));
        waitFor(() -> model.read(model::endpointCount) == 1);
        assertEquals(1L, only().statusCounts().get(Endpoint.NO_RESPONSE), "pending shows as no response yet");
        pipe.offer(rs(7, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":1}"));
        waitFor(() -> model.read(() -> only().statusCounts().containsKey(200)));
        assertFalse(only().statusCounts().containsKey(Endpoint.NO_RESPONSE));
        assertNotNull(only().averageDurationMs());
        assertEquals("extension-observed", only().durationSource());
        assertEquals(1, pipe.stats().processed.get());
    }

    @Test
    void sameBatchRequestAndResponseIngestedOnceComplete() {
        pipe = new CapturePipeline(Fx.ingestor(model), settings::get, new DedupIndex());
        pipe.close(); // stop worker; drive synchronously
        pipe.offer(rq(1, "POST /api/v1/orders HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"x\":1}"));
        pipe.offer(rs(1, "HTTP/1.1 201 Created\r\n\r\n"));
        pipe.offer(rs(99, "HTTP/1.1 200 OK\r\n\r\n")); // orphan: request never seen
        pipe.drainNowForTest();
        assertEquals(1, model.read(model::endpointCount));
        assertEquals(java.util.Map.of(201, 1L), only().statusCounts());
        assertEquals(1, only().count());
        assertEquals(1, pipe.stats().orphanResponses.get());
    }

    @Test
    void unansweredRequestsTimeOutAsNoResponse() {
        settings.set(new CaptureSettings(false, java.util.Set.of(ToolKind.PROXY), CaptureSettings.ScopeMode.BURP_SCOPE,
                List.of(), List.of(), CaptureSettings.ResourcePolicy.METADATA_FOR_STATIC, 1024, 100, 5000));
        pipe = new CapturePipeline(Fx.ingestor(model), settings::get, new DedupIndex());
        pipe.close();
        pipe.offer(rq(3, "GET /slow HTTP/1.1\r\n\r\n"));
        pipe.drainNowForTest();
        pipe.sweepTimeouts(System.nanoTime() + 6_000_000_000L);
        assertEquals(1, pipe.stats().noResponse.get());
        assertEquals(java.util.Map.of(Endpoint.NO_RESPONSE, 1L), only().statusCounts());
    }

    @Test
    void fullQueueDropsAndCountsInsteadOfBlocking() {
        settings.set(new CaptureSettings(false, java.util.Set.of(ToolKind.PROXY), CaptureSettings.ScopeMode.BURP_SCOPE,
                List.of(), List.of(), CaptureSettings.ResourcePolicy.METADATA_FOR_STATIC, 1024, 100, 5000));
        pipe = new CapturePipeline(Fx.ingestor(model), settings::get, new DedupIndex());
        pipe.close();
        int accepted = 0;
        for (int i = 0; i < 150; i++) if (pipe.offer(rq(i, "GET /x HTTP/1.1\r\n\r\n"))) accepted++;
        assertEquals(100, accepted);
        assertEquals(50, pipe.stats().dropped.get());
    }

    @Test
    void staticAndBinaryBodiesAreDroppedButMetadataKept() {
        pipe = new CapturePipeline(Fx.ingestor(model), settings::get, new DedupIndex());
        pipe.close();
        pipe.offer(rq(1, "GET /logo.png HTTP/1.1\r\n\r\n"));
        pipe.offer(rs(1, "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n\u0089PNG\u0000\u0000data"));
        pipe.drainNowForTest();
        var rec = model.read(() -> only());
        assertEquals(200, rec.lastStatus());
        assertEquals("image/png", rec.contentTypes().iterator().next());
    }

    @Test
    void largeBodiesAreBoundedAndOriginalLengthKept() {
        settings.set(CaptureSettings.defaults().withResources(CaptureSettings.ResourcePolicy.KEEP_ALL, 10));
        var cfg = settings.get();
        var req = io.attacksurfacemapper.domain.HttpWire.request(Fx.APP, b("POST /u HTTP/1.1\r\n\r\n0123456789ABCDEFGHIJ"), cfg.maxBodyBytes(), Instant.now(), -1);
        assertEquals(10, req.body().length);
        assertEquals(20, req.bodyLength());
        assertTrue(req.bodyTruncated());
    }

    @Test
    void scopePolicyHonoursModesAndExclusions() {
        CaptureSettings burp = CaptureSettings.defaults().withScope(CaptureSettings.ScopeMode.BURP_SCOPE, List.of(), List.of("/logout", "*.woff2", "metrics.acme.test"));
        ScopeCheck emptyBurpScope = ScopePolicy.build(burp, url -> false);
        assertFalse(emptyBurpScope.inScope(Fx.APP, "/home"), "empty Burp scope captures nothing");
        ScopeCheck s = ScopePolicy.build(burp, url -> url.startsWith("https://app.acme.test") || url.startsWith("https://metrics.acme.test"));
        assertTrue(s.inScope(Fx.APP, "/home"));
        assertFalse(s.inScope(Fx.APP, "/logout?x=1"));
        assertFalse(s.inScope(Fx.APP, "/f/a.WOFF2"));
        assertFalse(s.inScope(Origin.of("https", "metrics.acme.test", 443), "/"));

        CaptureSettings dom = CaptureSettings.defaults().withScope(CaptureSettings.ScopeMode.DOMAINS,
                List.of("*.acme.test", "https://legacy.test:8443"), List.of());
        ScopeCheck d = ScopePolicy.build(dom, null);
        assertTrue(d.inScope(Fx.APP, "/"));
        assertTrue(d.inScope(Origin.of("http", "acme.test", 80), "/"));
        assertTrue(d.inScope(Origin.of("https", "legacy.test", 8443), "/"));
        assertFalse(d.inScope(Origin.of("https", "legacy.test", 443), "/"));
        assertFalse(d.inScope(Origin.of("https", "evilacme.test", 443), "/"));
    }

    @Test
    void dedupRecognisesSameExchangeButKeepsRepeats() {
        DedupIndex d = new DedupIndex();
        d.add("fp", 1_000, "proxy:1");
        assertTrue(d.isDuplicate("fp", 3_000));
        assertFalse(d.isDuplicate("fp", 60_000), "same bytes much later is a genuine repeat");
        assertTrue(d.seenSource("proxy:1"));
        assertFalse(d.seenSource("proxy:2"));
    }
}
