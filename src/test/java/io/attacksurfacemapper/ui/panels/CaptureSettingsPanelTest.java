package io.attacksurfacemapper.ui.panels;

import io.attacksurfacemapper.app.MapperApp;
import io.attacksurfacemapper.capture.CaptureSettings;
import io.attacksurfacemapper.domain.ToolKind;
import io.attacksurfacemapper.settings.Prefs;
import io.attacksurfacemapper.ui.MapperUi;
import io.attacksurfacemapper.ui.HostBridge;
import io.attacksurfacemapper.ui.StandaloneBridge;
import io.attacksurfacemapper.ui.Workspace;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.swing.AbstractButton;
import javax.swing.JComponent;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.Container;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CaptureSettingsPanelTest {
    @TempDir
    Path home;

    /** A standalone host that, like Burp, accepts the settings panel into its own settings window. */
    static final java.util.concurrent.atomic.AtomicInteger settingsOpened = new java.util.concurrent.atomic.AtomicInteger();

    static HostBridge hostWithSettingsWindow(List<JComponent> registered) {
        StandaloneBridge base = new StandaloneBridge(true);
        return (HostBridge) Proxy.newProxyInstance(HostBridge.class.getClassLoader(), new Class<?>[]{HostBridge.class}, (p, m, a) -> {
            if (m.getName().equals("registerSettingsPanel")) {
                registered.add((JComponent) a[0]);
                return true;
            }
            if (m.getName().equals("captureSettingsLocation")) return "Burp Settings → Extensions → X";
            if (m.getName().equals("openSettingsWindow")) { settingsOpened.incrementAndGet(); return null; }
            try {
                return m.invoke(base, a);
            } catch (InvocationTargetException e) {
                throw e.getCause();
            }
        });
    }

    static List<String> buttonTexts(Container c) {
        List<String> out = new ArrayList<>();
        for (Component k : c.getComponents()) {
            if (k instanceof AbstractButton b && b.getText() != null) out.add(b.getText());
            if (k instanceof Container cc) out.addAll(buttonTexts(cc));
        }
        return out;
    }

    @Test
    void hostedPanelReplacesToolbarButtonAndAppliesRevertsAndFollowsProject() throws Exception {
        MapperApp app = new MapperApp(home, new Prefs.Memory(), url -> true);
        app.openInitial();
        List<JComponent> registered = new ArrayList<>();
        MapperUi ui = MapperUi.create(app, hostWithSettingsWindow(registered));
        try {
            SwingUtilities.invokeAndWait(() -> {
                CaptureSettingsPanel p = ui.settingsPanel();
                assertEquals(List.of(p), registered, "panel handed to the host once");
                List<String> toolbar = buttonTexts((Workspace) ui.suiteTab());
                assertFalse(toolbar.contains("Capture settings…"), "no toolbar button when the host shows the panel: " + toolbar);
                assertTrue(buttonTexts(p).containsAll(List.of("Apply", "Revert")));

                // Assess ▾ → Capture settings… opens the host's settings window (no dialog of our own)
                settingsOpened.set(0);
                javax.swing.JPopupMenu menu = ((Workspace) ui.suiteTab()).assessMenu().menu();
                javax.swing.JMenuItem item = java.util.Arrays.stream(menu.getComponents())
                        .filter(c -> c instanceof javax.swing.JMenuItem mi && "Capture settings…".equals(mi.getText()))
                        .map(c -> (javax.swing.JMenuItem) c).findFirst().orElseThrow();
                assertTrue(item.getToolTipText().contains("Burp Settings → Extensions → X"));
                item.doClick();
                assertEquals(1, settingsOpened.get());
                assertTrue(java.util.Arrays.stream(java.awt.Window.getWindows()).noneMatch(w -> w.isShowing() && w instanceof javax.swing.JDialog),
                        "no capture settings dialog in Burp");

                // edit → dirty; revert → back to the saved settings
                boolean intruderBefore = app.captureSettings().tools().contains(ToolKind.INTRUDER);
                p.toolBoxes().get(ToolKind.INTRUDER).doClick();
                assertTrue(p.dirty());
                p.reload();
                assertFalse(p.dirty());
                assertEquals(intruderBefore, p.toolBoxes().get(ToolKind.INTRUDER).isSelected());

                // edit → apply saves into the project and keeps the pause state
                app.setCaptureSettings(app.captureSettings().withPaused(true));
                p.domainsMode().doClick();
                p.domainText().setText("app.acme.test\n*.api.acme.test");
                p.apply();
                CaptureSettings s = app.captureSettings();
                assertEquals(CaptureSettings.ScopeMode.DOMAINS, s.scopeMode());
                assertEquals(List.of("app.acme.test", "*.api.acme.test"), s.domains());
                assertTrue(s.paused(), "pause toggled in the toolbar is not overwritten");
                assertFalse(p.dirty());
                assertEquals("Applied.", p.status());
            });
            if (!java.awt.GraphicsEnvironment.isHeadless()) {
                assertTrue(io.attacksurfacemapper.ui.UiPreview.render(ui.settingsPanel(), 900, 560, "capture-settings-panel").toFile().length() > 5_000);
            }
            // another project with different settings: the panel follows it
            app.open(app.projects().create("Second"));
            assertTrue(app.captureSettings().domains().isEmpty(), "the new project has its own settings");
            SwingUtilities.invokeAndWait(() -> { });
            SwingUtilities.invokeAndWait(() -> {
                CaptureSettingsPanel p = ui.settingsPanel();
                assertEquals(app.captureSettings().domains(), CaptureSettingsPanel.lines(p.domainText().getText()));
                assertFalse(p.dirty());
            });
        } finally {
            SwingUtilities.invokeAndWait(ui::dispose);
            app.close();
        }
    }

    @Test
    void standaloneKeepsTheToolbarButton() throws Exception {
        MapperApp app = new MapperApp(home, new Prefs.Memory(), url -> true);
        app.openInitial();
        MapperUi ui = MapperUi.create(app, new StandaloneBridge(true));
        try {
            SwingUtilities.invokeAndWait(() -> {
                assertTrue(buttonTexts((Workspace) ui.suiteTab()).contains("Capture settings…"));
                javax.swing.JPopupMenu menu = ((Workspace) ui.suiteTab()).assessMenu().menu();
                assertTrue(java.util.Arrays.stream(menu.getComponents()).noneMatch(c -> c instanceof javax.swing.JMenuItem mi
                        && "Capture settings…".equals(mi.getText())), "standalone uses the toolbar button");
            });
        } finally {
            SwingUtilities.invokeAndWait(ui::dispose);
            app.close();
        }
    }
}
