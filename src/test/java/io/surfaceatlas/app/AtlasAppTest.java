package io.surfaceatlas.app;

import io.surfaceatlas.capture.CaptureSettings;
import io.surfaceatlas.fixture.Fx;
import io.surfaceatlas.settings.Prefs;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AtlasAppTest {
    @TempDir
    Path home;

    @Test
    void lifecycleOpenSwitchReopenAndShutdown() throws Exception {
        Prefs prefs = new Prefs.Memory();
        AtlasApp app = new AtlasApp(home, prefs, url -> url.contains("acme.test"));
        var first = app.openInitial();
        assertEquals("Default assessment", first.name());
        assertFalse(app.model().read(() -> app.model().categories().isEmpty()), "checklist installed");
        assertEquals(3, app.model().read(() -> app.model().roles().size()));
        app.setCaptureSettings(app.captureSettings().withPaused(true));
        app.ingestor().ingest(List.of(Fx.get("/api/v1/users/1").build()));
        app.saveNow();

        var second = app.projects().create("Second");
        app.open(second);
        assertEquals(0, app.model().read(app.model()::endpointCount), "project switch isolates data");
        assertFalse(app.captureSettings().paused(), "capture settings are per project");
        app.open(first);
        assertEquals(1, app.model().read(app.model()::endpointCount));
        assertTrue(app.captureSettings().paused());
        assertTrue(app.model().read(() -> app.model().groups().stream().anyMatch(g -> g.contains(app.model().endpoints().iterator().next().id()))),
                "default group rules suggested 'users' → Account & profile");
        app.close();
        assertTrue(app.threadsStopped(), "no worker threads survive unload");

        AtlasApp again = new AtlasApp(home, prefs, url -> true);
        assertEquals(first.id(), again.openInitial().id(), "last project reopened");
        assertFalse(again.recoveredFromCrash());
        assertEquals(CaptureSettings.ScopeMode.BURP_SCOPE, again.captureSettings().scopeMode());
        again.close();
    }
}
