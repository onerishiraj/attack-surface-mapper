package io.surfaceatlas.ai;

import io.surfaceatlas.settings.Prefs;

import java.awt.Component;
import java.util.List;

/** AI providers beyond Burp AI. This edition uses Burp AI only, so there are none. */
public final class ExternalProviders {
    private ExternalProviders() {}

    public static List<AiProvider> list(Prefs prefs, HttpTransport http) { return List.of(); }

    public static boolean configurable() { return false; }

    public static String settingsTooltip() { return ""; }

    public static void openSettings(Component owner, io.surfaceatlas.ui.UiContext ctx) {}
}
