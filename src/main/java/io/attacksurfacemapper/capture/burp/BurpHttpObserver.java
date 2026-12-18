package io.attacksurfacemapper.capture.burp;

import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import io.attacksurfacemapper.capture.CaptureEvent;
import io.attacksurfacemapper.capture.CapturePipeline;
import io.attacksurfacemapper.capture.CaptureSettings;
import io.attacksurfacemapper.domain.Origin;
import io.attacksurfacemapper.domain.ResourceKind;
import io.attacksurfacemapper.domain.ScopeCheck;
import io.attacksurfacemapper.domain.ToolKind;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Supplier;

/**
 * Passive observer registered once via {@code http().registerHttpHandler}. It sees Proxy, Repeater, Intruder,
 * Scanner and extension traffic, so no separate Proxy listener is registered (that would duplicate events).
 * Messages are always returned unchanged; work here is limited to filtering and a bounded byte copy.
 */
public final class BurpHttpObserver implements HttpHandler {
    private static final int MAX_TRACKED = 100_000;
    private final Supplier<CapturePipeline> pipelines;
    private final Supplier<CaptureSettings> settings;
    private final Supplier<ScopeCheck> scope;
    private final Map<String, Boolean> tracked = Collections.synchronizedMap(new LinkedHashMap<>(1024, 0.75f, false) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
            return size() > MAX_TRACKED;
        }
    });

    public BurpHttpObserver(Supplier<CapturePipeline> pipelines, Supplier<CaptureSettings> settings, Supplier<ScopeCheck> scope) {
        this.pipelines = pipelines;
        this.settings = settings;
        this.scope = scope;
    }

    @Override
    public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent req) {
        CapturePipeline pipeline = pipelines.get();
        if (pipeline == null) return RequestToBeSentAction.continueWith(req);
        try {
            observeRequest(pipeline, req);
        } catch (Throwable t) {
            pipeline.stats().errors.incrementAndGet();
            pipeline.stats().lastError = "request callback: " + t.getClass().getSimpleName();
        }
        return RequestToBeSentAction.continueWith(req);
    }

    private void observeRequest(CapturePipeline pipeline, HttpRequestToBeSent req) {
        CaptureSettings s = settings.get();
        if (s.paused()) return;
        pipeline.stats().seen.incrementAndGet();
        ToolKind tool = ToolKind.fromName(req.toolSource().toolType().name());
        if (!s.tools().contains(tool)) {
            pipeline.stats().toolFiltered.incrementAndGet();
            return;
        }
        Origin origin = BurpMessages.origin(req.httpService());
        if (tool == ToolKind.EXTENSIONS && io.attacksurfacemapper.ai.ExternalProviders.isOwnTraffic(origin.host(), origin.port())) {
            pipeline.stats().toolFiltered.incrementAndGet();
            return;
        }
        String target = req.path();
        if (!scope.get().inScope(origin, target)) {
            if (pipeline.stats().outOfScope.incrementAndGet() == 1) {
                io.attacksurfacemapper.util.Log.info("First request outside the capture scope was skipped (scope mode " + s.scopeMode()
                        + "). Out-of-scope traffic is never recorded; see the status bar for counts");
            }
            return;
        }
        boolean staticPath = ResourceKind.classify(target, null, null, null).isStatic();
        if (staticPath && s.resourcePolicy() == CaptureSettings.ResourcePolicy.SKIP_STATIC) {
            pipeline.stats().skippedByPolicy.incrementAndGet();
            return;
        }
        BurpMessages.Bounded b = BurpMessages.bounded(req, s.maxBodyBytes());
        if (pipeline.offer(new CaptureEvent.Request(req.messageId(), tool, Instant.now(), System.nanoTime(), origin, b.raw(),
                b.bodyLength(), staticPath))) {
            tracked.put(key(tool, req.messageId()), staticPath);
        }
    }

    @Override
    public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived resp) {
        CapturePipeline pipeline = pipelines.get();
        if (pipeline == null) return ResponseReceivedAction.continueWith(resp);
        try {
            ToolKind tool = ToolKind.fromName(resp.toolSource().toolType().name());
            Boolean staticPath = tracked.remove(key(tool, resp.messageId()));
            if (staticPath != null) {
                CaptureSettings s = settings.get();
                int max = staticPath && s.resourcePolicy() != CaptureSettings.ResourcePolicy.KEEP_ALL ? 0 : s.maxBodyBytes();
                BurpMessages.Bounded b = BurpMessages.bounded(resp, max);
                pipeline.offer(new CaptureEvent.Response(resp.messageId(), tool, Instant.now(), System.nanoTime(), b.raw(), b.bodyLength()));
            }
        } catch (Throwable t) {
            pipeline.stats().errors.incrementAndGet();
            pipeline.stats().lastError = "response callback: " + t.getClass().getSimpleName();
        }
        return ResponseReceivedAction.continueWith(resp);
    }

    private static String key(ToolKind tool, int id) {
        return tool.name() + ":" + id;
    }
}
