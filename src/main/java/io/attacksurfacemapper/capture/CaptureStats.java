package io.attacksurfacemapper.capture;

import java.util.concurrent.atomic.AtomicLong;

/** Live counters shown in the status bar. Dropped events are counted, never hidden. */
public final class CaptureStats {
    public final AtomicLong seen = new AtomicLong();
    public final AtomicLong outOfScope = new AtomicLong();
    public final AtomicLong toolFiltered = new AtomicLong();
    public final AtomicLong skippedByPolicy = new AtomicLong();
    public final AtomicLong queued = new AtomicLong();
    public final AtomicLong dropped = new AtomicLong();
    public final AtomicLong processed = new AtomicLong();
    public final AtomicLong noResponse = new AtomicLong();
    public final AtomicLong orphanResponses = new AtomicLong();
    public final AtomicLong errors = new AtomicLong();
    public volatile int pending;
    public volatile int queueDepth;
    public volatile String lastError;

    public String summary() {
        return "seen " + seen + " · recorded " + processed + " · out of scope " + outOfScope + " · pending " + pending + " · queue " + queueDepth
                + " · dropped " + dropped + " · no response " + noResponse;
    }
}
