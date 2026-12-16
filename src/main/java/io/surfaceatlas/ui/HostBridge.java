package io.surfaceatlas.ui;

import io.surfaceatlas.domain.HttpRecord;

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
    default java.util.List<io.surfaceatlas.ai.AiProvider> aiProviders() { return java.util.List.of(); }

    /** Networking for AI connector settings ("Test connection"); null outside Burp. */
    default io.surfaceatlas.ai.HttpTransport aiTransport() { return null; }

    /** Burp history/site-map source; null outside Burp. */
    io.surfaceatlas.capture.HistorySource history();
}
