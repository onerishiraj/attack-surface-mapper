package io.attacksurfacemapper.capture;

import java.util.concurrent.atomic.AtomicBoolean;

/** Progress + cancellation shared by every importer. */
public final class ImportProgress {
    public interface Listener {
        void progress(long done, long total, String phase);
    }

    private final AtomicBoolean cancelled = new AtomicBoolean();
    private final Listener listener;

    public ImportProgress(Listener listener) {
        this.listener = listener == null ? (d, t, p) -> {} : listener;
    }

    public static ImportProgress none() {
        return new ImportProgress(null);
    }

    public void cancel() { cancelled.set(true); }
    public boolean cancelled() { return cancelled.get(); }
    public void report(long done, long total, String phase) { listener.progress(done, total, phase); }
}
