package io.attacksurfacemapper.ui;

import io.attacksurfacemapper.domain.HttpRecord;

import java.awt.Component;
import java.awt.Font;
import java.awt.Frame;

/**
 * What the UI needs from the host (Burp). The Burp implementation uses native editors and the supported
 * Repeater/Intruder hand-off; a standalone implementation exists for tests. Sending to a Burp tool never sends
 * the request over the network by itself.
 */
public interface HostBridge {
    interface MessageViewer {
        Component component();

        void show(HttpRecord record);

        void clear();
    }

    MessageViewer requestViewer();

    MessageViewer responseViewer();

    /** Null when available, otherwise the reason (shown on the disabled action). */
    String sendUnavailableReason(HttpRecord r);

    void sendToRepeater(HttpRecord r, String caption);

    void sendToIntruder(HttpRecord r);

    boolean darkTheme();

    Font displayFont();

    Font monoFont();

    Frame ownerFrame();

    void applyHostTheme(Component c);

    String editionLabel();

    boolean professional();

    /** AI providers the host offers (Burp AI inside Burp, plus any configured external ones). */
    default java.util.List<io.attacksurfacemapper.ai.AiProvider> aiProviders() { return java.util.List.of(); }

    /** Where the user finds capture settings, as shown in hints (plain text; callers escape it). */
    default String captureSettingsLocation() { return "Capture settings…"; }

    /**
     * Offers the capture-settings panel to the host's own settings UI. Returns true when the host shows it there
     * (Burp's Settings window), in which case the toolbar has no separate settings button; false keeps the dialog.
     */
    default boolean registerSettingsPanel(javax.swing.JComponent panel, java.util.Set<String> keywords) { return false; }

    /** Opens the host's settings window, where a panel registered above lives. */
    default void openSettingsWindow() {}


    /** Burp history/site-map source; null outside Burp. */
    io.attacksurfacemapper.capture.HistorySource history();
}
