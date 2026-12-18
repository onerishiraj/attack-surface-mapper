package io.attacksurfacemapper.ui.dialogs;

import io.attacksurfacemapper.project.ProjectStore;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JSpinner;
import javax.swing.SpinnerNumberModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.GridLayout;
import java.awt.Window;
import java.util.Locale;

/**
 * Storage of the open project: size and evidence counts, and an explicit, previewed prune that strips HTTP bodies
 * from older repeats. Metadata rows, the first observation and the newest N observations of every endpoint keep
 * their full evidence. Pruning cannot be undone, so the dialog offers a backup first.
 */
public final class StorageDialog extends JDialog {
    private final UiContext ctx;
    private final JLabel size = new JLabel(), records = new JLabel(), bodies = new JLabel(), preview = new JLabel(" ");
    private final JSpinner keep = new JSpinner(new SpinnerNumberModel(5, 1, 1000, 1));
    private final JButton prune;
    private int pending = -1;

    public StorageDialog(Window owner, UiContext ctx, Runnable backup) {
        super(io.attacksurfacemapper.ui.Ui.owner(owner, ctx), io.attacksurfacemapper.Product.NAME + " storage", ModalityType.APPLICATION_MODAL);
        this.ctx = ctx;
        JPanel stats = new JPanel(new GridLayout(0, 2, 8, 4));
        stats.setBorder(BorderFactory.createEmptyBorder(10, 12, 6, 12));
        stats.add(Ui.plain("Project"));
        stats.add(Ui.plain(ctx.app.current() == null ? "-" : ctx.app.current().name()));
        stats.add(Ui.plain("Database size on disk"));
        stats.add(size);
        stats.add(Ui.plain("Recorded exchanges"));
        stats.add(records);
        stats.add(Ui.plain("Exchanges with stored bodies"));
        stats.add(bodies);
        add(stats, BorderLayout.NORTH);

        JPanel mid = new JPanel(new BorderLayout(6, 6));
        mid.setBorder(BorderFactory.createTitledBorder("Prune evidence"));
        JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT));
        row.add(Ui.plain("Keep bodies for the newest"));
        keep.getAccessibleContext().setAccessibleName("Number of newest exchanges per endpoint that keep their bodies");
        row.add(keep);
        row.add(Ui.plain("exchanges of each endpoint"));
        mid.add(row, BorderLayout.NORTH);
        mid.add(Ui.muted("<html>The first observation of every endpoint always keeps its evidence. Older repeats keep their "
                + "metadata (time, status, size, role) but lose request and response bodies. This cannot be undone.</html>", ctx.theme()), BorderLayout.CENTER);
        preview.getAccessibleContext().setAccessibleName("Prune preview");
        mid.add(preview, BorderLayout.SOUTH);
        add(mid, BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        buttons.add(Ui.button("Back up first…", "Write a consistent copy of the project before pruning", e -> backup.run()));
        prune = Ui.button("Prune…", "Strip bodies from older repeats", e -> prune());
        prune.setEnabled(false);
        buttons.add(prune);
        buttons.add(Ui.button("Close", null, e -> dispose()));
        add(buttons, BorderLayout.SOUTH);
        keep.addChangeListener(e -> refresh());
        Ui.bindKey(getRootPane(), "ESCAPE", "close", this::dispose);
        refresh();
        pack();
        setSize(Math.max(getWidth(), 560), getHeight());
        setLocationRelativeTo(owner);
    }

    int keepValue() { return (Integer) keep.getValue(); }

    void setKeep(int n) { keep.setValue(n); }

    int pendingCount() { return pending; }

    private void refresh() {
        int n = keepValue();
        prune.setEnabled(false);
        preview.setText("Counting…");
        ctx.background(this, "Reading storage statistics", () -> {
            ctx.app.saveNow();
            ProjectStore st = ctx.app.store();
            return new Object[]{st.storageStats(), st.countPrunable(n)};
        }, r -> {
            if (n != keepValue()) return; // a newer count is on its way
            ProjectStore.StorageStats s = (ProjectStore.StorageStats) r[0];
            pending = (Integer) r[1];
            size.setText(human(s.bytes()));
            records.setText(String.format(Locale.ROOT, "%,d", s.records()));
            bodies.setText(String.format(Locale.ROOT, "%,d", s.recordsWithBodies()));
            preview.setText(pending == 0 ? "Nothing to prune with this setting."
                    : String.format(Locale.ROOT, "%,d exchanges would lose their bodies.", pending));
            prune.setEnabled(pending > 0);
        });
    }

    private void prune() {
        int n = keepValue();
        int c = JOptionPane.showConfirmDialog(this, String.format(Locale.ROOT,
                "Strip request and response bodies from %,d older exchanges?%nThis cannot be undone. Back up first if you may need them.", pending),
                "Prune evidence", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE);
        if (c != JOptionPane.OK_OPTION) return;
        runPrune(n);
    }

    /** Prunes without asking (the confirmation is in {@link #prune()}); package-private for tests. */
    void runPrune(int n) {
        prune.setEnabled(false);
        ctx.background(this, "Pruning evidence", () -> {
            ctx.app.saveNow();
            int stripped = ctx.app.store().pruneEvidence(n);
            ctx.app.store().vacuum();
            return stripped;
        }, stripped -> {
            preview.setText(String.format(Locale.ROOT, "Stripped bodies from %,d exchanges.", stripped));
            refresh();
        });
    }

    static String human(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format(Locale.ROOT, "%.1f KB", bytes / 1024.0);
        if (bytes < 1024L * 1024 * 1024) return String.format(Locale.ROOT, "%.1f MB", bytes / 1048576.0);
        return String.format(Locale.ROOT, "%.2f GB", bytes / 1073741824.0);
    }
}
