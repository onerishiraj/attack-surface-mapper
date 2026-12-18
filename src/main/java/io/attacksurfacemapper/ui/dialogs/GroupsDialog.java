package io.attacksurfacemapper.ui.dialogs;

import io.attacksurfacemapper.domain.Ids;
import io.attacksurfacemapper.graph.GroupClassifier;
import io.attacksurfacemapper.model.FunctionGroup;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;

import javax.swing.DefaultCellEditor;
import javax.swing.DefaultListModel;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.table.AbstractTableModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Window;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Function groups and their classification rules. Saving re-applies the rules: rule suggestions are recomputed,
 * memberships the operator confirmed or rejected are kept. Invalid regular expressions are refused.
 */
public final class GroupsDialog extends JDialog {
    private final UiContext ctx;
    private final DefaultListModel<FunctionGroup> groups = new DefaultListModel<>();
    private final JList<FunctionGroup> list = new JList<>(groups);
    private final RulesModel rules = new RulesModel();
    private final JTable table = new JTable(rules);
    private final JLabel info = Ui.plain(" ");
    private FunctionGroup editing;

    public GroupsDialog(Window owner, UiContext ctx) {
        super(io.attacksurfacemapper.ui.Ui.owner(owner, ctx), "Function groups and rules", ModalityType.APPLICATION_MODAL);
        this.ctx = ctx;
        list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        list.setCellRenderer((l, g, i, s, f) -> {
            long members = g.members.values().stream().filter(m -> m.status() != FunctionGroup.MemberStatus.REJECTED).count();
            JLabel lab = Ui.plain(g.name + "  (" + members + ")");
            lab.setOpaque(true);
            lab.setBackground(s ? l.getSelectionBackground() : l.getBackground());
            lab.setForeground(s ? l.getSelectionForeground() : l.getForeground());
            lab.setBorder(javax.swing.BorderFactory.createEmptyBorder(3, 8, 3, 8));
            return lab;
        });
        list.addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) select(list.getSelectedValue());
        });
        table.setDefaultEditor(FunctionGroup.Rule.Kind.class, new DefaultCellEditor(new JComboBox<>(FunctionGroup.Rule.Kind.values())));
        table.getAccessibleContext().setAccessibleName("Classification rules");
        JPanel left = new JPanel(new BorderLayout());
        left.add(new JScrollPane(list), BorderLayout.CENTER);
        JPanel lb = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        lb.add(Ui.button("New…", null, e -> newGroup()));
        lb.add(Ui.button("Rename…", null, e -> rename()));
        lb.add(Ui.button("Delete", null, e -> deleteGroup()));
        left.add(lb, BorderLayout.SOUTH);
        JPanel right = new JPanel(new BorderLayout());
        right.add(Ui.muted("Rules suggest members. Your confirmations and rejections are never overwritten.", ctx.theme()), BorderLayout.NORTH);
        right.add(new JScrollPane(table), BorderLayout.CENTER);
        JPanel rb = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        rb.add(Ui.button("Add rule", null, e -> {
            if (editing == null) return;
            stopEditing();
            editing.rules.add(new FunctionGroup.Rule(Ids.random("rule"), FunctionGroup.Rule.Kind.PATH_SEGMENT, "", true));
            rules.fireTableDataChanged();
        }));
        rb.add(Ui.button("Remove rule", null, e -> {
            int r = table.getSelectedRow();
            if (editing == null || r < 0) return;
            stopEditing();
            editing.rules.remove(r);
            rules.fireTableDataChanged();
        }));
        rb.add(Ui.button("Save and re-apply", "Validate the rules and recompute suggestions", e -> save()));
        rb.add(info);
        right.add(rb, BorderLayout.SOUTH);
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, left, right);
        split.setDividerLocation(230);
        add(split, BorderLayout.CENTER);
        JPanel close = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        close.add(Ui.button("Close", null, e -> dispose()));
        add(close, BorderLayout.SOUTH);
        Ui.bindKey(getRootPane(), "ESCAPE", "close", this::dispose);
        reload(null);
        setSize(860, 460);
        setLocationRelativeTo(owner);
    }

    private void stopEditing() {
        if (table.isEditing()) table.getCellEditor().stopCellEditing();
    }

    private void reload(String selectId) {
        ProjectModel m = ctx.model();
        List<FunctionGroup> gs = m.read(() -> m.groups().stream().map(FunctionGroup::copy).sorted(Comparator.comparingInt(g -> g.order)).toList());
        groups.clear();
        gs.forEach(groups::addElement);
        for (int i = 0; i < gs.size(); i++) if (gs.get(i).id.equals(selectId)) list.setSelectedIndex(i);
        if (list.getSelectedIndex() < 0 && !gs.isEmpty()) list.setSelectedIndex(0);
    }

    private void select(FunctionGroup g) {
        stopEditing();
        editing = g == null ? null : g.copy();
        rules.fireTableDataChanged();
        info.setText(" ");
    }

    /** Returns an error message, or null when every enabled rule is valid. */
    static String validate(List<FunctionGroup.Rule> rs) {
        for (FunctionGroup.Rule r : rs) {
            if (r.pattern() == null || r.pattern().isBlank()) return "A rule has an empty pattern";
            if (r.kind() == FunctionGroup.Rule.Kind.PATH_REGEX || r.kind() == FunctionGroup.Rule.Kind.OPERATION_REGEX
                    || r.kind() == FunctionGroup.Rule.Kind.PATH_SEGMENT) {
                String err = GroupClassifier.validate(r.pattern());
                if (err != null) return "Invalid pattern \"" + r.pattern() + "\": " + err;
            }
        }
        return null;
    }

    private void save() {
        if (editing == null) return;
        stopEditing();
        String err = validate(editing.rules);
        if (err != null) {
            info.setText(err);
            info.setForeground(io.attacksurfacemapper.ui.Theme.hex(0xE5534B));
            return;
        }
        ProjectModel m = ctx.model();
        FunctionGroup before = m.read(() -> m.group(editing.id) == null ? null : m.group(editing.id).copy());
        FunctionGroup g = editing.copy();
        int added = m.write(() -> GroupClassifier.reclassify(m, g));
        FunctionGroup after = m.read(() -> m.group(g.id).copy());
        if (before != null) ctx.undo.push("Edit group rules", () -> m.write(() -> m.putGroup(before.copy())), () -> m.write(() -> m.putGroup(after.copy())));
        info.setText("Saved: " + added + " suggested members");
        info.setForeground(ctx.theme().muted);
        ctx.refresher.flushNow();
        reload(g.id);
    }

    private void newGroup() {
        String name = JOptionPane.showInputDialog(this, "Group name (for example \"Room management\")", "New function group", JOptionPane.PLAIN_MESSAGE);
        if (name == null || name.isBlank()) return;
        ProjectModel m = ctx.model();
        int order = m.read(() -> m.groups().stream().mapToInt(x -> x.order).max().orElse(0) + 1);
        FunctionGroup g = new FunctionGroup(Ids.random("grp"), name.strip(), order, 0x7A8BA8);
        m.write(() -> m.putGroup(g));
        ctx.undo.push("New function group", () -> m.write(() -> m.removeGroup(g.id)), () -> m.write(() -> m.putGroup(g.copy())));
        ctx.refresher.flushNow();
        reload(g.id);
    }

    private void rename() {
        FunctionGroup g = list.getSelectedValue();
        if (g == null) return;
        String name = (String) JOptionPane.showInputDialog(this, "New name", "Rename group", JOptionPane.PLAIN_MESSAGE, null, null, g.name);
        if (name == null || name.isBlank()) return;
        ProjectModel m = ctx.model();
        FunctionGroup before = m.read(() -> m.group(g.id).copy());
        FunctionGroup after = before.copy();
        after.name = name.strip();
        m.write(() -> m.putGroup(after));
        ctx.undo.push("Rename group", () -> m.write(() -> m.putGroup(before.copy())), () -> m.write(() -> m.putGroup(after.copy())));
        ctx.refresher.flushNow();
        reload(g.id);
    }

    private void deleteGroup() {
        FunctionGroup g = list.getSelectedValue();
        if (g == null) return;
        if (JOptionPane.showConfirmDialog(this, "Delete group \"" + g.name + "\"? Endpoints are not deleted.", "Delete group",
                JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) return;
        ProjectModel m = ctx.model();
        FunctionGroup before = m.read(() -> m.group(g.id).copy());
        m.write(() -> m.removeGroup(g.id));
        ctx.undo.push("Delete group", () -> m.write(() -> m.putGroup(before.copy())), () -> m.write(() -> m.removeGroup(g.id)));
        ctx.refresher.flushNow();
        reload(null);
    }

    final class RulesModel extends AbstractTableModel {
        final String[] cols = {"On", "Kind", "Pattern"};

        @Override public int getRowCount() { return editing == null ? 0 : editing.rules.size(); }
        @Override public int getColumnCount() { return 3; }
        @Override public String getColumnName(int c) { return cols[c]; }
        @Override public Class<?> getColumnClass(int c) { return c == 0 ? Boolean.class : c == 1 ? FunctionGroup.Rule.Kind.class : String.class; }
        @Override public boolean isCellEditable(int r, int c) { return true; }

        @Override
        public Object getValueAt(int r, int c) {
            FunctionGroup.Rule x = editing.rules.get(r);
            return c == 0 ? x.enabled() : c == 1 ? x.kind() : x.pattern();
        }

        @Override
        public void setValueAt(Object v, int r, int c) {
            FunctionGroup.Rule x = editing.rules.get(r);
            editing.rules.set(r, new FunctionGroup.Rule(x.id(), c == 1 ? (FunctionGroup.Rule.Kind) v : x.kind(),
                    c == 2 ? String.valueOf(v).strip() : x.pattern(), c == 0 ? (Boolean) v : x.enabled()));
        }
    }

}
