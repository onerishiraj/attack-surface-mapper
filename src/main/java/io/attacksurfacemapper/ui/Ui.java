package io.attacksurfacemapper.ui;

import javax.swing.AbstractAction;
import javax.swing.Action;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import java.awt.event.ActionEvent;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.function.Consumer;

/** Small Swing helpers shared by panels. */
public final class Ui {
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", Locale.ROOT).withZone(ZoneId.systemDefault());
    private static final DateTimeFormatter SHORT = DateTimeFormatter.ofPattern("HH:mm:ss", Locale.ROOT).withZone(ZoneId.systemDefault());

    private Ui() {}

    public static Action action(String name, String tooltip, Consumer<ActionEvent> run) {
        java.util.Objects.requireNonNull(run, "action for " + name);
        Action a = new AbstractAction(name) {
            @Override
            public void actionPerformed(ActionEvent e) {
                run.accept(e);
            }
        };
        if (tooltip != null) a.putValue(Action.SHORT_DESCRIPTION, tooltip);
        return a;
    }

    public static JButton button(String name, String tooltip, Consumer<ActionEvent> run) {
        JButton b = new JButton(action(name, tooltip, run));
        b.setFocusable(true);
        return b;
    }

    public static JLabel muted(String text, Theme t) {
        JLabel l = new JLabel(text);
        l.setForeground(t.muted);
        l.setFont(t.small);
        return l;
    }

    public static void bindKey(JComponent c, String stroke, String name, Runnable r) {
        c.getInputMap(JComponent.WHEN_IN_FOCUSED_WINDOW).put(KeyStroke.getKeyStroke(stroke), name);
        c.getActionMap().put(name, action(name, null, e -> r.run()));
    }

    public static void pad(JComponent c, int v, int h) {
        c.setBorder(BorderFactory.createEmptyBorder(v, h, v, h));
    }

    public static String time(long epochMs) {
        return epochMs <= 0 ? "—" : TIME.format(Instant.ofEpochMilli(epochMs));
    }

    public static String shortTime(long epochMs) {
        return epochMs <= 0 ? "—" : SHORT.format(Instant.ofEpochMilli(epochMs));
    }

    public static String count(long n) {
        if (n < 10_000) return String.valueOf(n);
        if (n < 1_000_000) return String.format(Locale.ROOT, "%.1fk", n / 1000.0);
        return String.format(Locale.ROOT, "%.1fM", n / 1_000_000.0);
    }

    public static String bytes(long n) {
        if (n < 1024) return n + " B";
        if (n < 1024 * 1024) return String.format(Locale.ROOT, "%.1f KB", n / 1024.0);
        if (n < 1024L * 1024 * 1024) return String.format(Locale.ROOT, "%.1f MB", n / 1024.0 / 1024);
        return String.format(Locale.ROOT, "%.2f GB", n / 1024.0 / 1024 / 1024);
    }

    public static void edt(Runnable r) {
        if (SwingUtilities.isEventDispatchThread()) r.run();
        else SwingUtilities.invokeLater(r);
    }

    /** Escapes text for use inside Swing HTML labels (captured data is never interpreted as markup). */
    public static String html(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder(s.length() + 16);
        for (char c : s.toCharArray()) {
            switch (c) {
                case '<' -> b.append("&lt;");
                case '>' -> b.append("&gt;");
                case '&' -> b.append("&amp;");
                case '"' -> b.append("&quot;");
                default -> b.append(c < 0x20 ? ' ' : c);
            }
        }
        return b.toString();
    }

    /** Plain label that never interprets "&lt;html&gt;" prefixes from captured data. */
    public static JLabel plain(String text) {
        JLabel l = new JLabel();
        l.putClientProperty("html.disable", Boolean.TRUE);
        l.setText(text);
        return l;
    }

    /**
     * The owner for a dialog: the given window, or Burp's main frame when the caller is not on screen. Every dialog is
     * parented this way so it stays with Burp (BApp requirement) and never becomes an ownerless top-level window.
     */
    public static java.awt.Window owner(java.awt.Window w, UiContext ctx) {
        return w != null ? w : ctx.host.ownerFrame();
    }
}
