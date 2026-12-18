package io.attacksurfacemapper.ai;

import io.attacksurfacemapper.settings.Prefs;

import java.awt.Component;
import java.util.List;

/** AI providers beyond Burp AI: none. Burp AI is the only provider. */
public final class ExternalProviders {
    private ExternalProviders() {}

    public static List<AiProvider> list(Prefs prefs, burp.api.montoya.MontoyaApi api) { return List.of(); }

    public static boolean configurable() { return false; }

    public static String settingsTooltip() { return ""; }

    public static void openSettings(Component owner, io.attacksurfacemapper.ui.UiContext ctx) {}

    /** No AI requests are made through Burp's HTTP client, so no captured traffic is ever excluded here. */
    public static boolean isOwnTraffic(String host, int port) { return false; }
}
