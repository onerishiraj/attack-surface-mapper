package io.attacksurfacemapper.ui.dialogs;

import io.attacksurfacemapper.assessment.Role;
import io.attacksurfacemapper.assessment.TestCategory;
import io.attacksurfacemapper.domain.Ids;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;

import javax.swing.DefaultListModel;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.ListSelectionModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Window;
import java.util.ArrayList;
import java.util.List;

/** Roles (accounts / privilege levels used during testing) and the checklist categories used for coverage. */
public final class RolesDialog extends JDialog {
    private final UiContext ctx;
    private final DefaultListModel<Role> roles = new DefaultListModel<>();
    private final JList<Role> roleList = new JList<>(roles);
    private final DefaultListModel<TestCategory> cats = new DefaultListModel<>();
    private final JList<TestCategory> catList = new JList<>(cats);

    public RolesDialog(Window owner, UiContext ctx) {
        super(io.attacksurfacemapper.ui.Ui.owner(owner, ctx), "Roles and checklist", ModalityType.APPLICATION_MODAL);
        this.ctx = ctx;
        roleList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        catList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        roleList.setCellRenderer((l, r, i, s, f) -> cell(l, r.name() + (r.description().isEmpty() ? "" : " — " + r.description()), s));
        catList.setCellRenderer((l, c, i, s, f) -> cell(l, c.name() + (c.group() == null || c.group().isEmpty() ? "" : "  [" + c.group() + "]"), s));
        JTabbedPane tabs = new JTabbedPane();
        JPanel rp = new JPanel(new BorderLayout());
        rp.add(Ui.muted("Roles label traffic you capture while \"acting as\" a role or recording a workflow; they drive the access matrix.", ctx.theme()),
                BorderLayout.NORTH);
        rp.add(new JScrollPane(roleList), BorderLayout.CENTER);
        JPanel rb = new JPanel(new FlowLayout(FlowLayout.LEFT));
        rb.add(Ui.button("Add…", null, e -> addRole()));
        rb.add(Ui.button("Edit…", null, e -> editRole()));
        rb.add(Ui.button("Delete", null, e -> deleteRole()));
        rp.add(rb, BorderLayout.SOUTH);
        tabs.addTab("Roles", rp);
        JPanel cp = new JPanel(new BorderLayout());
        cp.add(Ui.muted("Coverage counts an endpoint × category pair as covered when you mark it Pass or Finding.", ctx.theme()),
                BorderLayout.NORTH);
        cp.add(new JScrollPane(catList), BorderLayout.CENTER);
        JPanel cb = new JPanel(new FlowLayout(FlowLayout.LEFT));
        cb.add(Ui.button("Add…", null, e -> addCategory()));
        cb.add(Ui.button("Rename…", null, e -> renameCategory()));
        cb.add(Ui.button("Move up", null, e -> moveCategory(-1)));
        cb.add(Ui.button("Move down", null, e -> moveCategory(1)));
        cb.add(Ui.button("Delete", "Test results recorded for this category are kept but no longer counted", e -> deleteCategory()));
        cp.add(cb, BorderLayout.SOUTH);
        tabs.addTab("Checklist", cp);
        add(tabs, BorderLayout.CENTER);
        JPanel close = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        close.add(Ui.button("Close", null, e -> dispose()));
        add(close, BorderLayout.SOUTH);
        Ui.bindKey(getRootPane(), "ESCAPE", "close", this::dispose);
        reload();
        setSize(620, 440);
        setLocationRelativeTo(owner);
    }

    private static JLabel cell(JList<?> l, String text, boolean sel) {
        JLabel lab = Ui.plain(text);
        lab.setOpaque(true);
        lab.setBackground(sel ? l.getSelectionBackground() : l.getBackground());
        lab.setForeground(sel ? l.getSelectionForeground() : l.getForeground());
        lab.setBorder(javax.swing.BorderFactory.createEmptyBorder(3, 8, 3, 8));
        return lab;
    }

    private void reload() {
        ProjectModel m = ctx.model();
        roles.clear();
        m.read(() -> List.copyOf(m.roles())).forEach(roles::addElement);
        cats.clear();
        m.read(m::categories).forEach(cats::addElement);
    }

    private void changed() {
        ctx.refresher.flushNow();
        reload();
    }

    private void addRole() {
        String name = JOptionPane.showInputDialog(this, "Role name (for example \"Tenant admin\")", "Add role", JOptionPane.PLAIN_MESSAGE);
        if (name == null || name.isBlank()) return;
        Role r = new Role(Ids.random("role"), name.strip(), "", 0x7A8BA8);
        ProjectModel m = ctx.model();
        m.write(() -> m.putRole(r));
        ctx.undo.push("Add role", () -> m.write(() -> m.removeRole(r.id())), () -> m.write(() -> m.putRole(r)));
        changed();
    }

    private void editRole() {
        Role r = roleList.getSelectedValue();
        if (r == null) return;
        String name = (String) JOptionPane.showInputDialog(this, "Name", "Edit role", JOptionPane.PLAIN_MESSAGE, null, null, r.name());
        if (name == null || name.isBlank()) return;
        String desc = (String) JOptionPane.showInputDialog(this, "Description (optional, never a password)", "Edit role",
                JOptionPane.PLAIN_MESSAGE, null, null, r.description());
        Role n = new Role(r.id(), name.strip(), desc == null ? r.description() : desc.strip(), r.color());
        ProjectModel m = ctx.model();
        m.write(() -> m.putRole(n));
        ctx.undo.push("Edit role", () -> m.write(() -> m.putRole(r)), () -> m.write(() -> m.putRole(n)));
        changed();
    }

    private void deleteRole() {
        Role r = roleList.getSelectedValue();
        if (r == null) return;
        if (JOptionPane.showConfirmDialog(this, "Delete role \"" + r.name() + "\"? Observations already attributed to it stay in the project.",
                "Delete role", JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) return;
        ProjectModel m = ctx.model();
        m.write(() -> m.removeRole(r.id()));
        ctx.undo.push("Delete role", () -> m.write(() -> m.putRole(r)), () -> m.write(() -> m.removeRole(r.id())));
        changed();
    }

    private void setCategories(List<TestCategory> next, String label) {
        ProjectModel m = ctx.model();
        List<TestCategory> before = m.read(m::categories);
        List<TestCategory> renumbered = new ArrayList<>();
        for (int i = 0; i < next.size(); i++) {
            TestCategory c = next.get(i);
            renumbered.add(new TestCategory(c.id(), c.name(), c.group(), c.description(), i));
        }
        m.write(() -> m.setCategories(renumbered));
        ctx.undo.push(label, () -> m.write(() -> m.setCategories(before)), () -> m.write(() -> m.setCategories(renumbered)));
        changed();
    }

    private List<TestCategory> current() {
        return new ArrayList<>(ctx.model().read(ctx.model()::categories));
    }

    private void addCategory() {
        String name = JOptionPane.showInputDialog(this, "Checklist category (for example \"Mass assignment\")", "Add category",
                JOptionPane.PLAIN_MESSAGE);
        if (name == null || name.isBlank()) return;
        List<TestCategory> l = current();
        l.add(new TestCategory(Ids.random("cat"), name.strip(), "Custom", "", l.size()));
        setCategories(l, "Add checklist category");
    }

    private void renameCategory() {
        int i = catList.getSelectedIndex();
        if (i < 0) return;
        List<TestCategory> l = current();
        TestCategory c = l.get(i);
        String name = (String) JOptionPane.showInputDialog(this, "Name", "Rename category", JOptionPane.PLAIN_MESSAGE, null, null, c.name());
        if (name == null || name.isBlank()) return;
        l.set(i, new TestCategory(c.id(), name.strip(), c.group(), c.description(), c.order()));
        setCategories(l, "Rename checklist category");
        catList.setSelectedIndex(i);
    }

    private void moveCategory(int d) {
        int i = catList.getSelectedIndex();
        List<TestCategory> l = current();
        if (i < 0 || i + d < 0 || i + d >= l.size()) return;
        l.add(i + d, l.remove(i));
        setCategories(l, "Reorder checklist");
        catList.setSelectedIndex(i + d);
    }

    private void deleteCategory() {
        int i = catList.getSelectedIndex();
        if (i < 0) return;
        List<TestCategory> l = current();
        TestCategory c = l.remove(i);
        if (JOptionPane.showConfirmDialog(this, "Remove \"" + c.name() + "\" from the checklist?", "Delete category",
                JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) return;
        setCategories(l, "Delete checklist category");
    }
}
