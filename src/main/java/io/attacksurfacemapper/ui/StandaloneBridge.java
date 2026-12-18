package io.attacksurfacemapper.ui;

import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.domain.HttpWire;

import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import java.awt.Component;
import java.awt.Font;
import java.awt.Frame;
import java.nio.charset.StandardCharsets;

/** Host used by tests and the offline preview launcher: plain text viewers, no tool hand-off. */
public final class StandaloneBridge implements HostBridge {
    private final boolean dark;
    private final java.util.List<io.attacksurfacemapper.ai.AiProvider> ai;

    public StandaloneBridge(boolean dark) {
        this(dark, java.util.List.of());
    }

    /** With AI providers (tests and previews). */
    public StandaloneBridge(boolean dark, java.util.List<io.attacksurfacemapper.ai.AiProvider> ai) {
        this.dark = dark;
        this.ai = java.util.List.copyOf(ai);
    }

    @Override
    public java.util.List<io.attacksurfacemapper.ai.AiProvider> aiProviders() { return ai; }

    private static MessageViewer text(boolean request) {
        JTextArea area = new JTextArea();
        area.setEditable(false);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        JScrollPane sp = new JScrollPane(area);
        return new MessageViewer() {
            @Override public Component component() { return sp; }
            @Override public void show(HttpRecord r) {
                byte[] b = request ? HttpWire.toBytes(r.request) : r.response() == null ? new byte[0] : HttpWire.toBytes(r.response());
                area.setText(new String(b, 0, Math.min(b.length, 200_000), StandardCharsets.ISO_8859_1));
                area.setCaretPosition(0);
            }
            @Override public void clear() { area.setText(""); }
        };
    }

    @Override public MessageViewer requestViewer() { return text(true); }
    @Override public MessageViewer responseViewer() { return text(false); }
    @Override public String sendUnavailableReason(HttpRecord r) { return "Only available inside Burp Suite"; }
    @Override public void sendToRepeater(HttpRecord r, String caption) { throw new UnsupportedOperationException(); }
    @Override public void sendToIntruder(HttpRecord r) { throw new UnsupportedOperationException(); }
    @Override public boolean darkTheme() { return dark; }
    @Override public Font displayFont() { return new Font(Font.SANS_SERIF, Font.PLAIN, 13); }
    @Override public Font monoFont() { return new Font(Font.MONOSPACED, Font.PLAIN, 12); }
    private Frame owner;

    /** The frame dialogs fall back to (Burp's suite frame inside Burp); tests set one to check ownership. */
    public StandaloneBridge withOwnerFrame(Frame f) {
        owner = f;
        return this;
    }

    @Override public Frame ownerFrame() { return owner; }
    @Override public void applyHostTheme(Component c) { }
    @Override public String editionLabel() { return "Standalone"; }
    @Override public boolean professional() { return false; }
    @Override public io.attacksurfacemapper.capture.HistorySource history() { return null; }
}
