package io.attacksurfacemapper.ui;

import io.attacksurfacemapper.model.ChangeKind;
import io.attacksurfacemapper.model.ModelListener;
import io.attacksurfacemapper.model.ProjectModel;

import javax.swing.SwingUtilities;
import javax.swing.Timer;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Coalesces model change notifications (which arrive on worker threads, possibly hundreds per second) into at
 * most one EDT refresh per interval, so live traffic never floods the UI.
 */
public final class UiRefresher implements ModelListener {
    public interface Target {
        void refresh(Set<ChangeKind> kinds);
    }

    private final List<Target> targets = new CopyOnWriteArrayList<>();
    private final EnumSet<ChangeKind> pending = EnumSet.noneOf(ChangeKind.class);
    private final Timer timer;
    private final ProjectModel model;

    public UiRefresher(ProjectModel model, int intervalMs) {
        this.model = model;
        this.timer = new Timer(intervalMs, e -> flush());
        this.timer.setRepeats(false);
        model.addListener(this);
    }

    public void add(Target t) { targets.add(t); }
    public void remove(Target t) { targets.remove(t); }

    @Override
    public void modelChanged(Set<ChangeKind> kinds, long seq) {
        synchronized (pending) {
            pending.addAll(kinds);
        }
        SwingUtilities.invokeLater(() -> {
            if (!timer.isRunning()) timer.start();
        });
    }

    /** Immediate refresh after a local edit (keeps the UI responsive to the operator's own actions). */
    public void flushNow() {
        timer.stop();
        flush();
    }

    private void flush() {
        Set<ChangeKind> kinds;
        synchronized (pending) {
            if (pending.isEmpty()) return;
            kinds = EnumSet.copyOf(pending);
            pending.clear();
        }
        for (Target t : targets) {
            try {
                t.refresh(kinds);
            } catch (RuntimeException e) {
                io.attacksurfacemapper.util.Log.error("View refresh failed", e);
            }
        }
    }

    public void dispose() {
        timer.stop();
        model.removeListener(this);
        targets.clear();
    }
}
