package io.attacksurfacemapper.ui.views;

import io.attacksurfacemapper.assessment.Finding;
import io.attacksurfacemapper.assessment.Severity;
import io.attacksurfacemapper.assessment.TestCategory;
import io.attacksurfacemapper.domain.Ids;
import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.model.ChangeKind;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.ui.Theme;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;
import io.attacksurfacemapper.ui.View;
import io.attacksurfacemapper.ui.dialogs.EndpointPicker;

import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/** Findings list and editor. Imported scanner issues stay unverified until a person verifies them. */
public final class FindingsView implements View {
    private List<Finding> rows = List.of();
    private final UiContext ctx;
    private final JPanel root = new JPanel(new BorderLayout());
    private final Model model = new Model();
    private final JTable table = new JTable(model);
    private final JTextField title = new JTextField();
    private final JComboBox<Severity> severity = new JComboBox<>(Severity.values());
    private final JComboBox<Finding.Verification> verification = new JComboBox<>(Finding.Verification.values());
    private final JComboBox<Object> category = new JComboBox<>();
    private final JTextArea description = new JTextArea(5, 30);
    private final JTextArea remediation = new JTextArea(3, 30);
    private final DefaultListModel<String> linked = new DefaultListModel<>();
    private final JList<String> linkedList = new JList<>(linked);
    private final JButton save;
    private List<String> linkedIds = new ArrayList<>();
    private String editing;
    /** True while the editor holds changes that are not saved yet; external refreshes then leave it alone. */
    private boolean dirty;
    private boolean loading;
    private boolean adjusting;

    public FindingsView(UiContext ctx) {
        this.ctx = ctx;
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setAutoCreateRowSorter(true);
        DefaultTableCellRenderer r = new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean f, int row, int c) {
                JLabel l = (JLabel) super.getTableCellRendererComponent(t, v, sel, f, row, c);
                if (!sel && c == 0 && v instanceof String s) l.setForeground(severityColor(s));
                else if (!sel) l.setForeground(t.getForeground());
                return l;
            }
        };
        r.putClientProperty("html.disable", Boolean.TRUE);
        table.setDefaultRenderer(Object.class, r);
        table.getAccessibleContext().setAccessibleName("Findings");
        table.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting() || adjusting) return;
            int v = table.getSelectedRow();
            if (v >= 0) edit(rows.get(table.convertRowIndexToModel(v)));
        });

        JPanel form = new JPanel(new GridBagLayout());
        Ui.pad(form, 8, 10);
        GridBagConstraints g = new GridBagConstraints();
        g.insets = new Insets(3, 3, 3, 3);
        g.anchor = GridBagConstraints.NORTHWEST;
        g.fill = GridBagConstraints.HORIZONTAL;
        int y = 0;
        y = row(form, g, y, "Title", title);
        JPanel sv = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        sv.add(severity);
        sv.add(new JLabel("Verification"));
        sv.add(verification);
        sv.add(new JLabel("Category"));
        sv.add(category);
        y = row(form, g, y, "Severity", sv);
        description.setLineWrap(true);
        description.setWrapStyleWord(true);
        remediation.setLineWrap(true);
        remediation.setWrapStyleWord(true);
        y = row(form, g, y, "Description", new JScrollPane(description));
        y = row(form, g, y, "Remediation", new JScrollPane(remediation));
        linkedList.setVisibleRowCount(4);
        linkedList.setCellRenderer((l, v, i, s, f) -> {
            JLabel lab = Ui.plain(v);
            lab.setOpaque(true);
            lab.setBackground(s ? l.getSelectionBackground() : l.getBackground());
            lab.setForeground(s ? l.getSelectionForeground() : l.getForeground());
            return lab;
        });
        JPanel links = new JPanel(new BorderLayout());
        links.add(new JScrollPane(linkedList), BorderLayout.CENTER);
        JPanel lb = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        lb.add(Ui.button("Link selected", "Link the endpoints selected in any view", e -> linkSelected()));
        lb.add(Ui.button("Link…", "Choose an endpoint", e -> linkPick()));
        lb.add(Ui.button("Unlink", null, e -> unlink()));
        links.add(lb, BorderLayout.SOUTH);
        y = row(form, g, y, "Endpoints", links);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        save = Ui.button("Save", null, e -> save());
        buttons.add(save);
        buttons.add(Ui.button("Delete", null, e -> delete()));
        g.gridx = 1;
        g.gridy = y;
        form.add(buttons, g);

        JPanel top = new JPanel(new BorderLayout());
        JPanel tb = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 3));
        tb.add(Ui.button("New finding", "Create a finding linked to the current selection", e -> newFinding()));
        tb.add(Ui.muted("Findings from Burp's scanner are imported as unverified. Mark them verified or false positive after checking.", ctx.theme()));
        top.add(tb, BorderLayout.NORTH);
        top.add(new JScrollPane(table), BorderLayout.CENTER);
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, top, new JScrollPane(form));
        split.setResizeWeight(0.45);
        split.setBorder(null);
        root.add(split, BorderLayout.CENTER);
        setEditorEnabled(false);
        title.getAccessibleContext().setAccessibleName("Finding title");
        severity.getAccessibleContext().setAccessibleName("Finding severity");
        verification.getAccessibleContext().setAccessibleName("Finding verification");
        category.getAccessibleContext().setAccessibleName("Finding checklist category");
        description.getAccessibleContext().setAccessibleName("Finding description");
        remediation.getAccessibleContext().setAccessibleName("Finding remediation");
        linkedList.getAccessibleContext().setAccessibleName("Endpoints linked to the finding");
        javax.swing.event.DocumentListener dl = new javax.swing.event.DocumentListener() {
            public void insertUpdate(javax.swing.event.DocumentEvent e) { markDirty(); }
            public void removeUpdate(javax.swing.event.DocumentEvent e) { markDirty(); }
            public void changedUpdate(javax.swing.event.DocumentEvent e) { markDirty(); }
        };
        title.getDocument().addDocumentListener(dl);
        description.getDocument().addDocumentListener(dl);
        remediation.getDocument().addDocumentListener(dl);
        severity.addActionListener(e -> markDirty());
        verification.addActionListener(e -> markDirty());
        category.addActionListener(e -> markDirty());
    }

    private void markDirty() {
        if (!loading && editing != null) {
            dirty = true;
            save.setText("Save *");
        }
    }

    public boolean hasUnsavedChanges() { return dirty; }

    private static int row(JPanel p, GridBagConstraints g, int y, String label, JComponent c) {
        g.gridx = 0;
        g.gridy = y;
        g.weightx = 0;
        p.add(new JLabel(label), g);
        g.gridx = 1;
        g.weightx = 1;
        p.add(c, g);
        return y + 1;
    }



    private java.awt.Color severityColor(String s) {
        return switch (s.toLowerCase(Locale.ROOT)) {
            case "critical", "high" -> Theme.hex(0xE5534B);
            case "medium" -> Theme.hex(0xD9A400);
            case "low" -> Theme.hex(0x3D8BFD);
            default -> ctx.theme().muted;
        };
    }

    @Override public String id() { return "findings"; }
    @Override public String title() { return "Findings"; }
    @Override public JComponent component() { return root; }
    @Override public void setFilter(EndpointFilter f) { reload(); }

    @Override
    public void refresh(Set<ChangeKind> kinds) {
        if (kinds.contains(ChangeKind.FINDINGS) || kinds.contains(ChangeKind.PROJECT)) reload();
    }

    @Override public void selectionChanged(Object source) {}

    @Override
    public String counts() {
        long open = rows.stream().filter(Finding::open).count();
        return rows.size() + " findings, " + open + " open";
    }

    public List<Finding> rows() { return rows; }

    void reload() {
        ProjectModel m = ctx.model();
        rows = m.read(() -> m.findings().stream().sorted(Comparator.comparing((Finding f) -> -f.severity().ordinal())
                .thenComparing(Finding::title)).toList());
        List<TestCategory> cats = m.read(m::categories);
        boolean wasLoading = loading;
        loading = true;
        category.removeAllItems();
        category.addItem("—");
        cats.forEach(c -> category.addItem(new CatItem(c.id(), c.name())));
        loading = wasLoading;
        adjusting = true;
        model.fireTableDataChanged();
        adjusting = false;
        if (editing != null) {
            Finding f = m.read(() -> m.finding(editing));
            if (f == null) clearEditor();
            else if (!dirty) edit(f);
        }
    }

    private record CatItem(String id, String name) {
        @Override public String toString() { return name; }
    }

    private void setEditorEnabled(boolean b) {
        for (JComponent c : List.of(title, severity, verification, category, description, remediation, linkedList, save)) c.setEnabled(b);
    }

    private void clearEditor() {
        loading = true;
        editing = null;
        dirty = false;
        title.setText("");
        description.setText("");
        remediation.setText("");
        linked.clear();
        linkedIds = new ArrayList<>();
        setEditorEnabled(false);
        loading = false;
    }

    private void edit(Finding f) {
        if (dirty && editing != null && !editing.equals(f.id())) save();
        loading = true;
        editing = f.id();
        title.setText(f.title());
        severity.setSelectedItem(f.severity());
        verification.setSelectedItem(f.verification());
        category.setSelectedIndex(0);
        for (int i = 1; i < category.getItemCount(); i++)
            if (category.getItemAt(i) instanceof CatItem ci && ci.id().equals(f.categoryId())) category.setSelectedIndex(i);
        description.setText(f.description());
        description.setCaretPosition(0);
        remediation.setText(f.remediation());
        linkedIds = new ArrayList<>(f.endpointIds());
        refreshLinked();
        setEditorEnabled(true);
        loading = false;
        dirty = false;
        save.setText("Save");
        if (!f.endpointIds().isEmpty()) ctx.selection.select(this, new LinkedHashSet<>(f.endpointIds()), f.endpointIds().get(0));
    }

    private void refreshLinked() {
        linked.clear();
        ProjectModel m = ctx.model();
        for (String id : linkedIds) {
            Endpoint e = m.read(() -> m.endpoint(id));
            linked.addElement(e == null ? "(missing endpoint)" : e.method() + " " + e.origin().label() + e.displayPath());
        }
    }

    private void newFinding() {
        long now = System.currentTimeMillis();
        List<String> sel = new ArrayList<>(ctx.selection.selected());
        Finding f = new Finding(Ids.random("f"), "New finding", Severity.MEDIUM, Finding.Verification.UNVERIFIED, Finding.Source.MANUAL, sel, null,
                null, "", "", List.of(), List.of(), null, now, now);
        ProjectModel m = ctx.model();
        m.write(() -> m.putFinding(f));
        ctx.undo.push("New finding", () -> m.write(() -> m.removeFinding(f.id())), () -> m.write(() -> m.putFinding(f)));
        editing = f.id();
        ctx.refresher.flushNow();
        reload();
        selectRow(f.id());
        title.requestFocusInWindow();
        title.selectAll();
    }

    private void selectRow(String id) {
        for (int i = 0; i < rows.size(); i++) {
            if (rows.get(i).id().equals(id)) {
                int v = table.convertRowIndexToView(i);
                table.getSelectionModel().setSelectionInterval(v, v);
            }
        }
    }

    private void save() {
        if (editing == null) return;
        ProjectModel m = ctx.model();
        Finding before = m.read(() -> m.finding(editing));
        if (before == null) return;
        String cat = category.getSelectedItem() instanceof CatItem ci ? ci.id() : null;
        Finding after = new Finding(before.id(), title.getText().strip().isEmpty() ? "Untitled finding" : title.getText().strip(),
                (Severity) severity.getSelectedItem(), (Finding.Verification) verification.getSelectedItem(), before.source(), linkedIds,
                before.roleId(), cat, description.getText(), remediation.getText(), before.evidenceRecordIds(), before.links(),
                before.externalType(), before.created(), System.currentTimeMillis());
        dirty = false;
        save.setText("Save");
        if (Objects.equals(before, after)) return;
        m.write(() -> m.putFinding(after));
        ctx.undo.push("Edit finding", () -> m.write(() -> m.putFinding(before)), () -> m.write(() -> m.putFinding(after)));
        ctx.refresher.flushNow();
    }

    private void delete() {
        if (editing == null) return;
        ProjectModel m = ctx.model();
        Finding f = m.read(() -> m.finding(editing));
        if (f == null) return;
        if (JOptionPane.showConfirmDialog(root, "Delete finding \"" + f.title() + "\"?", "Delete finding", JOptionPane.OK_CANCEL_OPTION)
                != JOptionPane.OK_OPTION) return;
        m.write(() -> m.removeFinding(f.id()));
        ctx.undo.push("Delete finding", () -> m.write(() -> m.putFinding(f)), () -> m.write(() -> m.removeFinding(f.id())));
        clearEditor();
        ctx.refresher.flushNow();
    }

    private void linkSelected() {
        for (String id : ctx.selection.selected()) if (!linkedIds.contains(id)) linkedIds.add(id);
        refreshLinked();
        save();
    }

    private void linkPick() {
        EndpointPicker p = new EndpointPicker(SwingUtilities.getWindowAncestor(root), ctx, "Link endpoint");
        p.setVisible(true);
        if (p.result() != null && !linkedIds.contains(p.result())) {
            linkedIds.add(p.result());
            refreshLinked();
            save();
        }
    }

    private void unlink() {
        int i = linkedList.getSelectedIndex();
        if (i < 0) return;
        linkedIds.remove(i);
        refreshLinked();
        save();
    }

    final class Model extends AbstractTableModel {
        final String[] cols = {"Severity", "Title", "Verification", "Source", "Endpoints", "Updated"};

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }

        @Override
        public Object getValueAt(int r, int c) {
            Finding f = rows.get(r);
            return switch (c) {
                case 0 -> f.severity().label();
                case 1 -> f.title();
                case 2 -> f.verification().name().toLowerCase(Locale.ROOT).replace('_', ' ');
                case 3 -> f.source().name().toLowerCase(Locale.ROOT).replace('_', ' ');
                case 4 -> f.endpointIds().size();
                default -> Ui.time(f.updated());
            };
        }
    }
}
