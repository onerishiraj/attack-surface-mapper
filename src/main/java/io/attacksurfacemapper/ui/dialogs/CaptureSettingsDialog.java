package io.attacksurfacemapper.ui.dialogs;

import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;
import io.attacksurfacemapper.ui.panels.CaptureSettingsPanel;

import javax.swing.JDialog;
import javax.swing.JPanel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Window;

/** Capture settings outside Burp (standalone and tests). Inside Burp the same panel lives in Burp's Settings window. */
public final class CaptureSettingsDialog extends JDialog {
    private boolean saved;

    public CaptureSettingsDialog(Window owner, UiContext ctx) {
        super(Ui.owner(owner, ctx), "Capture settings", ModalityType.APPLICATION_MODAL);
        CaptureSettingsPanel panel = new CaptureSettingsPanel(ctx, false);
        add(panel, BorderLayout.CENTER);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        buttons.add(Ui.button("Cancel", null, e -> dispose()));
        var ok = Ui.button("Save", null, e -> {
            panel.apply();
            saved = true;
            dispose();
        });
        buttons.add(ok);
        getRootPane().setDefaultButton(ok);
        Ui.bindKey(getRootPane(), "ESCAPE", "close", this::dispose);
        add(buttons, BorderLayout.SOUTH);
        pack();
        setLocationRelativeTo(owner);
    }

    public boolean saved() { return saved; }
}
