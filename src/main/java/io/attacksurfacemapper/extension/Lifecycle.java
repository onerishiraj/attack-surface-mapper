package io.attacksurfacemapper.extension;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.core.Registration;
import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.capture.burp.BurpHttpObserver;
import io.attacksurfacemapper.project.ProjectManager;
import io.attacksurfacemapper.ui.MapperUi;
import io.attacksurfacemapper.util.Log;

import javax.swing.SwingUtilities;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** Single owner of every registration, thread and window the extension creates; torn down in reverse order. */
public final class Lifecycle {
    private final MontoyaApi api;
    private final List<Registration> registrations = new ArrayList<>();
    private volatile boolean running;
    private MapperApp app;
    private MapperUi ui;

    public Lifecycle(MontoyaApi api) {
        this.api = api;
    }

    public void start() {
        running = true;
        Path home = ProjectManager.defaultHome();
        Log.configure(api.logging()::logToOutput, api.logging()::logToError, home.resolve("logs").resolve(io.attacksurfacemapper.Product.SLUG + ".log"));
        var version = api.burpSuite().version();
        Log.info(io.attacksurfacemapper.Product.NAME + " " + io.attacksurfacemapper.Product.version() + " starting on " + version
                + " (" + version.edition().displayName() + ")");
        Diagnostics.run().forEach(Log::info);
        try {
            app = new MapperApp(home, new BurpPrefs(api.persistence().preferences()), url -> api.scope().isInScope(url));
            app.openInitial();
        } catch (Exception e) {
            Log.error(io.attacksurfacemapper.Product.NAME + " could not open its project store", e);
            throw new IllegalStateException(io.attacksurfacemapper.Product.NAME + " failed to start: " + e.getMessage(), e);
        }
        BurpHttpObserver observer = new BurpHttpObserver(app::pipeline, app::captureSettings, app::scope);
        registrations.add(api.http().registerHttpHandler(observer));
        boolean pro = version.edition() == BurpSuiteEdition.PROFESSIONAL;
        registerScannerIssues(pro);
        BurpBridge bridge = new BurpBridge(api, pro, app.prefs());
        ui = MapperUi.create(app, bridge);
        registrations.addAll(bridge.registrations()); // the capture settings panel in Burp's Settings window
        registrations.add(api.userInterface().registerSuiteTab(io.attacksurfacemapper.Product.NAME, ui.suiteTab()));
        Log.info(io.attacksurfacemapper.Product.NAME + " ready: capture " + (app.captureSettings().paused() ? "paused" : "active") + ", scope mode "
                + app.captureSettings().scopeMode());
    }

    /**
     * Professional: the configuration observations that overlap Burp's passive checks are also raised as Burp scanner
     * issues whenever Burp passively audits a message. Community has no scanner, so they stay in the Security tab only.
     */
    private void registerScannerIssues(boolean pro) {
        if (!pro) {
            Log.info("Burp Community: configuration observations are shown in the Security tab (this edition has no scanner)");
            return;
        }
        try {
            registrations.add(api.scanner().registerPassiveScanCheck(new PassiveObservationCheck(),
                    burp.api.montoya.scanner.scancheck.ScanCheckType.PER_REQUEST));
            Log.info("Configuration observations are also reported as Burp scanner issues when Burp passively audits traffic");
        } catch (RuntimeException | LinkageError e) {
            Log.info("Burp did not accept the passive scan check (" + e.getClass().getSimpleName() + "); observations stay in the Security tab");
        }
    }

    public void shutdown() {
        if (!running) return;
        running = false;
        // 1. stop new traffic from arriving, 2. close windows, 3. flush and close storage
        for (Registration r : registrations) {
            try {
                r.deregister();
            } catch (RuntimeException ignored) {
                // Burp may already have removed it during unload
            }
        }
        registrations.clear();
        if (ui != null) {
            try {
                if (SwingUtilities.isEventDispatchThread()) ui.dispose();
                else SwingUtilities.invokeAndWait(ui::dispose);
            } catch (Exception e) {
                Log.error("Closing " + io.attacksurfacemapper.Product.NAME + " windows failed", e);
            }
        }
        if (app != null) app.close();
        Log.info(io.attacksurfacemapper.Product.NAME + " unloaded cleanly (threads stopped: " + (app == null || app.threadsStopped()) + ")");
    }
}
