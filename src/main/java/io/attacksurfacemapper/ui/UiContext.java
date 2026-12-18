package io.attacksurfacemapper.ui;

import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.util.Log;

import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/** Everything a window needs, shared by the Burp tab and every pop-out window. */
public final class UiContext {
    public interface Task<T> {
        T run() throws Exception;
    }

    public final MapperApp app;
    public final HostBridge host;
    public final SelectionModel selection = new SelectionModel();
    public final UiRefresher refresher;
    public final UndoStack undo = new UndoStack();
    /** Role the operator says they are currently testing as (applies to new live traffic). Not persisted. */
    private volatile String actingRole;
    private volatile String actingLabel;
    private volatile Theme theme;
    private final ExecutorService jobs;
    private final ExecutorService layouts;
    private final ExecutorService ai;

    public UiContext(MapperApp app, HostBridge host) {
        this.app = app;
        this.host = host;
        this.refresher = new UiRefresher(app.model(), 250);
        this.theme = Theme.of(modeFor(app.prefs().get("theme")), host.displayFont(), host.monoFont());
        ClassLoader cl = getClass().getClassLoader();
        this.jobs = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, io.attacksurfacemapper.Product.SLUG + "-jobs");
            t.setDaemon(true);
            t.setContextClassLoader(cl);
            return t;
        });
        this.layouts = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, io.attacksurfacemapper.Product.SLUG + "-layout");
            t.setDaemon(true);
            t.setContextClassLoader(cl);
            t.setPriority(Thread.NORM_PRIORITY - 1);
            return t;
        });
        this.ai = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, io.attacksurfacemapper.Product.SLUG + "-ai");
            t.setDaemon(true);
            t.setContextClassLoader(cl);
            return t;
        });
    }

    /**
     * Runs a model call on its own thread (calls can take a minute and must not block evidence loading). The task
     * reports its own errors; unexpected exceptions are logged with their stack trace.
     */
    public void aiJob(Runnable r) {
        if (ai.isShutdown()) return;
        ai.execute(() -> {
            try {
                r.run();
            } catch (Throwable t) {
                Log.error("AI job failed", t);
            }
        });
    }

    public ProjectModel model() { return app.model(); }

    public String actingRole() { return actingRole; }
    public String actingLabel() { return actingLabel; }

    public void actAs(String roleId, String label) {
        actingRole = roleId;
        actingLabel = label;
        if (app.pipeline() != null) app.pipeline().session(label, roleId);
    }
    public Theme theme() { return theme; }

    private final java.util.List<Runnable> themeListeners = new java.util.concurrent.CopyOnWriteArrayList<>();

    public void addThemeListener(Runnable r) { themeListeners.add(r); }
    public void removeThemeListener(Runnable r) { themeListeners.remove(r); }

    /** "burp" (follow Burp's light/dark), "dark", "light" or "contrast". */
    public String themeChoice() {
        String v = app.prefs().get("theme");
        return v == null ? "burp" : v;
    }

    public void setThemeChoice(String choice) {
        app.prefs().put("theme", choice);
        theme = Theme.of(modeFor(choice), host.displayFont(), host.monoFont());
        themeListeners.forEach(Runnable::run);
    }

    private Theme.Mode modeFor(String choice) {
        if ("dark".equals(choice)) return Theme.Mode.DARK;
        if ("light".equals(choice)) return Theme.Mode.LIGHT;
        if ("contrast".equals(choice)) return Theme.Mode.HIGH_CONTRAST;
        return host.darkTheme() ? Theme.Mode.DARK : Theme.Mode.LIGHT;
    }

    public void setThemeMode(Theme.Mode m) {
        theme = Theme.of(m, host.displayFont(), host.monoFont());
        themeListeners.forEach(Runnable::run);
    }

    /** Runs work off the EDT, then delivers the result (or a readable error) on the EDT. */
    public <T> void background(Component parent, String what, Task<T> task, Consumer<T> done) {
        jobs.execute(() -> {
            try {
                T v = task.run();
                SwingUtilities.invokeLater(() -> done.accept(v));
            } catch (Throwable t) {
                Log.error(what + " failed", t);
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(parent, what + " failed:\n" + t.getMessage(),
                        io.attacksurfacemapper.Product.NAME, JOptionPane.ERROR_MESSAGE));
            }
        });
    }

    /** Runs a layout computation off the EDT (single thread, so layouts never compete with each other). */
    public void layout(Runnable r) {
        if (!layouts.isShutdown()) layouts.execute(r);
    }

    public void dispose() {
        refresher.dispose();
        jobs.shutdownNow();
        layouts.shutdownNow();
        ai.shutdownNow();
        try {
            jobs.awaitTermination(3, TimeUnit.SECONDS);
            layouts.awaitTermination(3, TimeUnit.SECONDS);
            ai.awaitTermination(3, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    public boolean jobsStopped() {
        return jobs.isTerminated() && layouts.isTerminated() && ai.isTerminated();
    }
}
