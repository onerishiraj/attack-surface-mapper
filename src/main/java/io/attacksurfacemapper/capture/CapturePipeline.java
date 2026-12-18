package io.attacksurfacemapper.capture;

import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.domain.HttpWire;
import io.attacksurfacemapper.domain.Provenance;
import io.attacksurfacemapper.domain.RequestData;
import io.attacksurfacemapper.domain.ResourceKind;
import io.attacksurfacemapper.domain.ResponseData;
import io.attacksurfacemapper.domain.ResponseState;
import io.attacksurfacemapper.graph.Ingestor;
import io.attacksurfacemapper.util.Bytes;
import io.attacksurfacemapper.util.Log;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

/**
 * Bounded hand-off from Burp callbacks to a single worker. {@link #offer} never blocks: when the queue is full the
 * event is dropped and counted. The worker correlates responses to requests by tool + message id, applies the
 * resource policy and feeds the {@link Ingestor} in batches.
 */
public final class CapturePipeline implements AutoCloseable {
    private static final int BATCH = 500;

    private final Ingestor ingestor;
    private final Supplier<CaptureSettings> settings;
    private final DedupIndex dedup;
    private final CaptureStats stats = new CaptureStats();
    private final BlockingQueue<CaptureEvent> queue;
    private final Map<String, Pending> pending = new LinkedHashMap<>();
    private final Thread worker;
    private volatile boolean running = true;
    private volatile String session;
    private volatile String roleId;

    private record Pending(HttpRecord record, long nanos, boolean ingested) {}

    public CapturePipeline(Ingestor ingestor, Supplier<CaptureSettings> settings, DedupIndex dedup) {
        this.ingestor = ingestor;
        this.settings = settings;
        this.dedup = dedup;
        this.queue = new ArrayBlockingQueue<>(settings.get().queueCapacity());
        ClassLoader cl = getClass().getClassLoader();
        this.worker = new Thread(this::run, io.attacksurfacemapper.Product.SLUG + "-capture");
        this.worker.setDaemon(true);
        this.worker.setContextClassLoader(cl);
        this.worker.start();
    }

    public CaptureStats stats() {
        return stats;
    }

    /** Session label applied to new live records (operator-chosen; never derived from cookies). */
    public void session(String label, String role) {
        this.session = label;
        this.roleId = role;
    }

    /** Called on Burp's thread. Never blocks. */
    public boolean offer(CaptureEvent e) {
        if (queue.offer(e)) {
            stats.queued.incrementAndGet();
            return true;
        }
        stats.dropped.incrementAndGet();
        return false;
    }

    private void run() {
        List<CaptureEvent> batch = new ArrayList<>(BATCH);
        long lastSweep = System.nanoTime();
        while (running) {
            try {
                CaptureEvent first = queue.poll(250, TimeUnit.MILLISECONDS);
                if (first != null) {
                    batch.add(first);
                    queue.drainTo(batch, BATCH - 1);
                    process(batch);
                    batch.clear();
                }
                if (System.nanoTime() - lastSweep > 1_000_000_000L) {
                    sweepTimeouts(System.nanoTime());
                    lastSweep = System.nanoTime();
                }
                stats.queueDepth = queue.size();
                stats.pending = pending.size();
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return;
            } catch (RuntimeException | Error ex) {
                stats.errors.incrementAndGet();
                stats.lastError = ex.getClass().getSimpleName() + ": " + ex.getMessage();
                Log.error("Capture worker error (batch of " + batch.size() + " skipped)", ex);
                batch.clear();
            }
        }
    }

    void process(List<CaptureEvent> batch) {
        CaptureSettings cfg = settings.get();
        List<HttpRecord> toIngest = new ArrayList<>();
        List<HttpRecord> toResolve = new ArrayList<>();
        for (CaptureEvent ev : batch) {
            String key = ev.tool() + ":" + ev.messageId();
            if (ev instanceof CaptureEvent.Request rq) {
                if (pending.containsKey(key)) continue; // same message reported twice: keep the first
                RequestData req = HttpWire.request(rq.origin(), rq.raw(), cfg.maxBodyBytes(), rq.time(), rq.fullBodyLength());
                HttpRecord rec = new HttpRecord(Provenance.LIVE, rq.tool(), req, null, ResponseState.PENDING, rq.messageId(),
                        null, session, roleId);
                pending.put(key, new Pending(rec, rq.nanos(), false));
                toIngest.add(rec);
            } else if (ev instanceof CaptureEvent.Response rs) {
                Pending p = pending.remove(key);
                if (p == null) {
                    stats.orphanResponses.incrementAndGet();
                    continue;
                }
                ResponseData resp = HttpWire.response(rs.raw(), cfg.maxBodyBytes(), rs.time(), rs.fullBodyLength());
                resp = applyBodyPolicy(cfg, p.record().request, resp);
                long ms = Math.max(0, (rs.nanos() - p.nanos()) / 1_000_000);
                p.record().complete(resp, ms, "extension-observed");
                if (p.ingested()) toResolve.add(p.record());
                stats.processed.incrementAndGet();
                dedup.add(p.record().fingerprint(), p.record().time().toEpochMilli(), null);
            }
        }
        // records whose response arrived in this same batch are ingested once, complete
        for (HttpRecord r : toIngest) {
            String key = r.tool + ":" + r.burpMessageId;
            Pending p = pending.get(key);
            if (p != null) pending.put(key, new Pending(p.record(), p.nanos(), true));
        }
        ingestor.ingest(toIngest);
        ingestor.resolve(toResolve);
    }

    static ResponseData applyBodyPolicy(CaptureSettings cfg, RequestData req, ResponseData resp) {
        if (resp.body() == null) return resp;
        ResourceKind kind = ResourceKind.classify(req.url().path(), resp.contentType(), null, null);
        boolean dropBody = (cfg.resourcePolicy() != CaptureSettings.ResourcePolicy.KEEP_ALL && kind.isStatic())
                || (Bytes.looksBinary(resp.body()) && kind != ResourceKind.API);
        if (!dropBody) return resp;
        return new ResponseData(resp.status(), resp.reason(), resp.headers(), null, resp.bodyLength(), resp.time());
    }

    void sweepTimeouts(long nowNanos) {
        long timeoutNanos = settings.get().responseTimeoutMs() * 1_000_000L;
        List<HttpRecord> expired = new ArrayList<>();
        Iterator<Map.Entry<String, Pending>> it = pending.entrySet().iterator();
        while (it.hasNext()) {
            Pending p = it.next().getValue();
            if (nowNanos - p.nanos() < timeoutNanos) break; // insertion order = arrival order
            it.remove();
            p.record().markNoResponse();
            stats.noResponse.incrementAndGet();
            if (p.ingested()) expired.add(p.record());
        }
        if (!expired.isEmpty()) ingestor.resolve(expired);
    }

    /** For tests: run one worker cycle synchronously. */
    void drainNowForTest() {
        List<CaptureEvent> batch = new ArrayList<>();
        queue.drainTo(batch);
        process(batch);
    }

    /** Marks all still-pending requests as having no observed response (used at shutdown). */
    public void flushPending() {
        sweepTimeouts(Long.MAX_VALUE);
    }

    @Override
    public void close() {
        running = false;
        worker.interrupt();
        try {
            worker.join(3000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    public boolean workerAlive() {
        return worker.isAlive();
    }

    static Instant now() {
        return Instant.now();
    }
}
