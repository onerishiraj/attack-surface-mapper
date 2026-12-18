package io.attacksurfacemapper.ui.dialogs;

import io.attacksurfacemapper.project.ProjectInfo;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;

import javax.swing.DefaultListModel;
import javax.swing.JDialog;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.ListSelectionModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Window;
import java.io.File;
import java.util.List;

/** Project lifecycle: open, create, rename, back up and delete (typed confirmation). */
public final class ProjectsDialog extends JDialog {
    private final UiContext ctx;
    private final DefaultListModel<ProjectInfo> listModel = new DefaultListModel<>();
    private final JList<ProjectInfo> list = new JList<>(listModel);
    private final Runnable onSwitch;

    public ProjectsDialog(Window owner, UiContext ctx, Runnable onSwitch) {
        super(io.attacksurfacemapper.ui.Ui.owner(owner, ctx), io.attacksurfacemapper.Product.NAME + " projects", ModalityType.APPLICATION_MODAL);
        this.ctx = ctx;
        this.onSwitch = onSwitch;
        list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        list.setCellRenderer((l, p, i, sel, f) -> {
            boolean current = ctx.app.current() != null && ctx.app.current().id().equals(p.id());
            JLabel lab = Ui.plain(p.name() + (current ? "   (open)" : "") + "   created " + Ui.time(p.created()));
            lab.setOpaque(true);
            lab.setBackground(sel ? l.getSelectionBackground() : l.getBackground());
            lab.setForeground(sel ? l.getSelectionForeground() : l.getForeground());
            lab.setBorder(javax.swing.BorderFactory.createEmptyBorder(3, 8, 3, 8));
            return lab;
        });
        add(new JScrollPane(list), BorderLayout.CENTER);
        JLabel where = Ui.plain("Stored locally in " + ctx.app.projects().root() + " (owner-only permissions, not encrypted)");
        Ui.pad(where, 6, 8);
        add(where, BorderLayout.NORTH);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        buttons.add(Ui.button("New…", null, e -> create()));
        buttons.add(Ui.button("Rename…", null, e -> rename()));
        buttons.add(Ui.button("Back up…", "Consistent copy of the project database", e -> backup()));
        buttons.add(Ui.button("Storage…", "Size of the open project and pruning of old evidence", e -> {
            if (ctx.app.current() != null) new StorageDialog(this, ctx, this::backup).setVisible(true);
        }));
        buttons.add(Ui.button("Delete…", null, e -> delete()));
        var open = Ui.button("Open", null, e -> open());
        buttons.add(open);
        buttons.add(Ui.button("Close", null, e -> dispose()));
        getRootPane().setDefaultButton(open);
        Ui.bindKey(getRootPane(), "ESCAPE", "close", this::dispose);
        add(buttons, BorderLayout.SOUTH);
        reload();
        setSize(640, 380);
        setLocationRelativeTo(owner);
    }

    private void reload() {
        try {
            List<ProjectInfo> ps = ctx.app.projects().list();
            listModel.clear();
            ps.forEach(listModel::addElement);
        } catch (Exception e) {
            JOptionPane.showMessageDialog(this, "Could not list projects: " + e.getMessage());
        }
    }

    private void create() {
        String name = JOptionPane.showInputDialog(this, "Project name (for example the client or application)", "New project",
                JOptionPane.PLAIN_MESSAGE);
        if (name == null) return;
        ctx.background(this, "Creating project", () -> {
            ProjectInfo p = ctx.app.projects().create(name);
            ctx.app.open(p);
            return p;
        }, p -> {
            ctx.undo.clear();
            onSwitch.run();
            dispose();
        });
    }

    private void open() {
        ProjectInfo p = list.getSelectedValue();
        if (p == null) return;
        ctx.background(this, "Opening project", () -> {
            ctx.app.open(p);
            return p;
        }, x -> {
            ctx.undo.clear();
            onSwitch.run();
            dispose();
        });
    }

    private void rename() {
        ProjectInfo p = list.getSelectedValue();
        if (p == null) return;
        String name = (String) JOptionPane.showInputDialog(this, "New name", "Rename project", JOptionPane.PLAIN_MESSAGE, null, null, p.name());
        if (name == null) return;
        try {
            ctx.app.projects().rename(p, name);
            reload();
            onSwitch.run();
        } catch (Exception e) {
            JOptionPane.showMessageDialog(this, "Rename failed: " + e.getMessage());
        }
    }

    private void backup() {
        ProjectInfo p = ctx.app.current();
        if (p == null) return;
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new File(p.name().replaceAll("[^A-Za-z0-9._-]+", "_") + "-backup.db"));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        File target = fc.getSelectedFile();
        if (target.exists()) {
            JOptionPane.showMessageDialog(this, "Choose a file name that does not exist yet.");
            return;
        }
        ctx.background(this, "Backing up project", () -> {
            ctx.app.saveNow();
            ctx.app.store().backupTo(target.toPath());
            return target;
        }, f -> JOptionPane.showMessageDialog(this, "Backup written to " + f + "\nIt contains captured traffic: store it securely."));
    }

    private void delete() {
        ProjectInfo p = list.getSelectedValue();
        if (p == null) return;
        if (ctx.app.current() != null && ctx.app.current().id().equals(p.id())) {
            JOptionPane.showMessageDialog(this, "Open another project before deleting this one.");
            return;
        }
        String typed = JOptionPane.showInputDialog(this, "This permanently deletes the project and all captured evidence.\n"
                + "Type the project name to confirm:", "Delete project", JOptionPane.WARNING_MESSAGE);
        if (typed == null || !typed.strip().equals(p.name())) return;
        try {
            ctx.app.projects().delete(p);
            reload();
        } catch (Exception e) {
            JOptionPane.showMessageDialog(this, "Delete failed: " + e.getMessage());
        }
    }
}
