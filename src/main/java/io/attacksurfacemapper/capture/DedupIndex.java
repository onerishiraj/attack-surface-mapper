package io.attacksurfacemapper.capture;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Recognises the same exchange arriving twice (live capture + Proxy history import, or a repeated import).
 * Genuinely repeated requests (same bytes, different time) are kept as separate observations.
 */
public final class DedupIndex {
    public static final long WINDOW_MS = 5_000;
    private final Map<String, List<Long>> byFingerprint = new HashMap<>();
    private final Set<String> sourceRefs = new HashSet<>();

    public synchronized boolean seenSource(String ref) {
        return ref != null && sourceRefs.contains(ref);
    }

    public synchronized boolean isDuplicate(String fingerprint, long time) {
        List<Long> times = byFingerprint.get(fingerprint);
        if (times == null) return false;
        for (long t : times) {
            if (Math.abs(t - time) <= WINDOW_MS) return true;
        }
        return false;
    }

    public synchronized void add(String fingerprint, long time, String sourceRef) {
        if (fingerprint != null) {
            List<Long> l = byFingerprint.computeIfAbsent(fingerprint, k -> new ArrayList<>(1));
            if (l.size() < 64) l.add(time);
        }
        if (sourceRef != null) sourceRefs.add(sourceRef);
    }

    public synchronized void clear() {
        byFingerprint.clear();
        sourceRefs.clear();
    }

    public synchronized int size() {
        return byFingerprint.size();
    }
}
