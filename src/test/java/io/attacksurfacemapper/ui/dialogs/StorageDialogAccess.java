package io.attacksurfacemapper.ui.dialogs;

import io.attacksurfacemapper.ui.UiContext;

import javax.swing.JDialog;

/** Test access to the package-private parts of {@link StorageDialog}. */
public final class StorageDialogAccess {
    private final StorageDialog d;

    public StorageDialogAccess(UiContext ctx) {
        d = new StorageDialog(null, ctx, () -> { });
    }

    public JDialog dialog() { return d; }
    public int pending() { return d.pendingCount(); }
    public int keep() { return d.keepValue(); }
    public void setKeep(int n) { d.setKeep(n); }
    public void runPrune(int n) { d.runPrune(n); }
}
