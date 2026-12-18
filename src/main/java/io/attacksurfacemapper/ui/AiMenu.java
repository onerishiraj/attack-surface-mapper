package io.attacksurfacemapper.ui;

import io.attacksurfacemapper.ai.ExternalProviders;
import io.attacksurfacemapper.ai.PromptLibrary;
import io.attacksurfacemapper.ai.PromptTemplate;
import io.attacksurfacemapper.assessment.AiAnalysis;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.security.Scenario;
import io.attacksurfacemapper.ui.dialogs.AiPreviewDialog;
import io.attacksurfacemapper.ui.dialogs.PromptLibraryDialog;

import javax.swing.JMenu;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.Window;
import java.util.function.Consumer;

/** "Analyze with AI ▸ prompt" menus. Every entry opens the preview first; nothing is sent from a menu. */
public final class AiMenu {
    private AiMenu() {}

    public static JMenu analyze(UiContext ctx, Component owner, String endpointId) {
        JMenu menu = new JMenu("Analyze with AI");
        menu.getAccessibleContext().setAccessibleDescription("Review a prompt about this endpoint before sending it to an AI model");
        String why = io.attacksurfacemapper.ai.AiService.unavailable(ctx);
        if (why != null) {
            JMenuItem off = new JMenuItem("Analyze with AI");
            off.setEnabled(false);
            off.setToolTipText(why);
            off.getAccessibleContext().setAccessibleDescription(why);
            return wrap(off);
        }
        for (PromptTemplate t : PromptLibrary.load(ctx.app.prefs())) {
            JMenuItem i = new JMenuItem(t.name());
            i.setToolTipText(t.description());
            i.addActionListener(e -> open(ctx, owner, endpointId, t, null, null));
            menu.add(i);
        }
        menu.addSeparator();
        JMenuItem lib = new JMenuItem("Prompt library…");
        lib.addActionListener(e -> library(ctx, owner));
        menu.add(lib);
        return menu;
    }

    /** A disabled item standing in for the submenu; returned as a JMenu so callers can treat both alike. */
    private static JMenu wrap(JMenuItem off) {
        JMenu m = new JMenu(off.getText());
        m.setEnabled(false);
        m.setToolTipText(off.getToolTipText());
        m.getAccessibleContext().setAccessibleDescription(off.getToolTipText());
        return m;
    }

    public static void open(UiContext ctx, Component owner, String endpointId, PromptTemplate t, Scenario s, Consumer<AiAnalysis> done) {
        Endpoint e = ctx.model().read(() -> ctx.model().endpoint(endpointId));
        if (e == null) return;
        String refusal = io.attacksurfacemapper.ai.AiService.refusal(ctx, e);
        if (refusal != null) {
            JOptionPane.showMessageDialog(owner, refusal, "Analyze with AI", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        Consumer<AiAnalysis> after = done != null ? done : a -> {
            if (a.failed()) {
                JOptionPane.showMessageDialog(owner, "AI analysis failed:\n" + a.error(), "Analyze with AI", JOptionPane.WARNING_MESSAGE);
            }
        };
        new AiPreviewDialog(window(ctx, owner), ctx, e, t, s, after).setVisible(true);
    }

    public static void library(UiContext ctx, Component owner) {
        new PromptLibraryDialog(window(ctx, owner), ctx).setVisible(true);
    }

    public static void settings(UiContext ctx, Component owner) {
        ExternalProviders.openSettings(owner, ctx);
    }

    static Window window(UiContext ctx, Component owner) {
        Window w = owner == null ? null : SwingUtilities.getWindowAncestor(owner);
        return w != null ? w : ctx.host.ownerFrame();
    }
}
