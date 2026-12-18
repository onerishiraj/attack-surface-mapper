package io.attacksurfacemapper.extension;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Registration;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.settings.SettingsPanel;
import io.attacksurfacemapper.capture.burp.FakeBurp;
import io.attacksurfacemapper.settings.Prefs;
import org.junit.jupiter.api.Test;

import javax.swing.JPanel;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Capture settings go to Burp's Settings window through the supported Montoya call, and are removed on unload. */
class BurpSettingsPanelTest {
    @Test
    void registersPanelAndKeepsRegistrationForUnload() {
        List<SettingsPanel> registered = new ArrayList<>();
        int[] deregistered = {0};
        Registration reg = FakeBurp.fake(Registration.class, Map.of("deregister", a -> { deregistered[0]++; return null; },
                "isRegistered", a -> deregistered[0] == 0));
        int[] opened = {0};
        UserInterface ui = FakeBurp.fake(UserInterface.class, Map.of("registerSettingsPanel", a -> {
            registered.add((SettingsPanel) a[0]);
            return reg;
        }, "openSettingsWindow", a -> { opened[0]++; return null; }));
        MontoyaApi api = FakeBurp.fake(MontoyaApi.class, Map.of("userInterface", a -> ui));
        BurpBridge bridge = new BurpBridge(api, false, new Prefs.Memory());

        JPanel panel = new JPanel();
        assertTrue(bridge.registerSettingsPanel(panel, Set.of("capture", "scope")));
        assertEquals(1, registered.size());
        assertSame(panel, registered.get(0).uiComponent());
        assertEquals(Set.of("capture", "scope"), registered.get(0).keywords());
        assertEquals(List.of(reg), bridge.registrations(), "kept so the lifecycle can deregister it on unload");
        assertTrue(bridge.captureSettingsLocation().startsWith("Burp Settings → Extensions → "));
        bridge.openSettingsWindow();
        assertEquals(1, opened[0], "Assess ▾ → Capture settings… opens Burp's Settings window");
    }

    @Test
    void olderBurpWithoutSettingsPanelsFallsBackToTheDialog() {
        UserInterface ui = FakeBurp.fake(UserInterface.class, Map.of("registerSettingsPanel", a -> {
            throw new UnsupportedOperationException("not in this Burp");
        }));
        MontoyaApi api = FakeBurp.fake(MontoyaApi.class, Map.of("userInterface", a -> ui));
        BurpBridge bridge = new BurpBridge(api, false, new Prefs.Memory());
        assertFalse(bridge.registerSettingsPanel(new JPanel(), Set.of()));
        assertTrue(bridge.registrations().isEmpty());
    }
}
