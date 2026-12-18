package io.attacksurfacemapper.ui.panels;

import io.attacksurfacemapper.assessment.Role;
import io.attacksurfacemapper.assessment.Severity;
import io.attacksurfacemapper.assessment.TestCategory;
import io.attacksurfacemapper.assessment.TestResult;
import io.attacksurfacemapper.assessment.TestStatus;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;

import javax.swing.DefaultCellEditor;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.BorderLayout;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;

/** Checklist category × role test status for one endpoint. Every change is undoable. */
public final class TestsPanel extends JPanel {
    private String endpointId;
    private List<TestCategory> categories = List.of();
    private List<String> roleIds = List.of();
    private List<String> roleNames = List.of();
    private final UiContext ctx;
    private final Model model = new Model();
    private final JTable table = new JTable(model);
    private final JTextField note = new JTextField();
    private final JLabel noteLabel = Ui.plain("Note for selected cell");

    public TestsPanel(UiContext ctx) {
        super(new BorderLayout());
        this.ctx = ctx;
        table.setRowHeight(Math.max(22, table.getRowHeight() + 4));
        table.setDefaultEditor(TestStatus.class, new DefaultCellEditor(new JComboBox<>(TestStatus.values())));
        table.setDefaultRenderer(TestStatus.class, new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean f, int r, int c) {
                TestStatus s = (TestStatus) v;
                JLabel l = (JLabel) super.getTableCellRendererComponent(t, s == null ? "—" : s.shortLabel(), sel, f, r, c);
                l.setToolTipText(s == null ? null : s.label());
                if (!sel) l.setForeground(color(s));
                return l;
            }
        });
        table.getAccessibleContext().setAccessibleName("Test status by checklist category and role");
        note.getAccessibleContext().setAccessibleName("Note for the selected test cell");
        table.getSelectionModel().addListSelectionListener(e -> loadNote());
        table.getColumnModel().getSelectionModel().addListSelectionListener(e -> loadNote());
        table.setCellSelectionEnabled(true);
        add(new JScrollPane(table), BorderLayout.CENTER);
        add(Ui.muted("Click a cell to set its status. Columns are roles; \"Any role\" is not role-specific.", ctx.theme()), BorderLayout.NORTH);
        JPanel south = new JPanel(new BorderLayout(6, 2));
        Ui.pad(south, 4, 6);
        south.add(noteLabel, BorderLayout.NORTH);
        south.add(note, BorderLayout.CENTER);
        note.addActionListener(e -> saveNote());
        note.addFocusListener(new java.awt.event.FocusAdapter() {
            @Override
            public void focusLost(java.awt.event.FocusEvent e) {
                saveNote();
            }
        });
        add(south, BorderLayout.SOUTH);
    }

    private java.awt.Color color(TestStatus s) {
        if (s == null) return ctx.theme().muted;
        return switch (s) {
            case PASS -> io.attacksurfacemapper.ui.Theme.hex(0x2EB67D);
            case FINDING -> io.attacksurfacemapper.ui.Theme.hex(0xE5534B);
            case IN_PROGRESS, NEEDS_RETEST -> io.attacksurfacemapper.ui.Theme.hex(0xD9A400);
            case BLOCKED -> io.attacksurfacemapper.ui.Theme.hex(0xB07CFF);
            default -> ctx.theme().muted;
        };
    }

    public void show(String endpointId) {
        if (table.isEditing()) table.getCellEditor().stopCellEditing();
        if (this.endpointId != null && !java.util.Objects.equals(this.endpointId, endpointId)) saveNote(); // keep a typed note
        this.endpointId = endpointId;
        ProjectModel m = ctx.model();
        categories = m.read(m::categories);
        List<String> ids = new ArrayList<>(), names = new ArrayList<>();
        ids.add(TestResult.ANY_ROLE);
        names.add("Any role");
        m.read(() -> {
            for (Role r : m.roles()) {
                ids.add(r.id());
                names.add(r.name());
            }
            return null;
        });
        roleIds = ids;
        roleNames = names;
        model.fireTableStructureChanged();
        table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        for (int i = 0; i < table.getColumnCount(); i++) table.getColumnModel().getColumn(i).setPreferredWidth(i == 0 ? 190 : 86);
        note.setText("");
    }

    private int[] cell() {
        int r = table.getSelectedRow(), c = table.getSelectedColumn();
        return r < 0 || c < 1 ? null : new int[]{r, c};
    }

    private void loadNote() {
        int[] rc = cell();
        if (rc == null || endpointId == null) {
            noteLabel.setText("Select a cell to add a note");
            note.setText("");
            return;
        }
        TestResult t = current(rc[0], rc[1]);
        noteLabel.setText("Note: " + categories.get(rc[0]).name() + " / " + roleNames.get(rc[1] - 1));
        note.setText(t == null ? "" : t.note());
    }

    private void saveNote() {
        int[] rc = cell();
        if (rc == null || endpointId == null) return;
        TestResult t = current(rc[0], rc[1]);
        String text = note.getText();
        if (t == null && text.isBlank() || t != null && t.note().equals(text)) return;
        TestResult n = t == null ? new TestResult(endpointId, roleIds.get(rc[1] - 1), categories.get(rc[0]).id(), TestStatus.IN_PROGRESS, text,
                List.of(), null, System.currentTimeMillis())
                : new TestResult(t.endpointId(), t.roleId(), t.categoryId(), t.status(), text, t.evidenceRecordIds(), t.severity(), System.currentTimeMillis());
        apply(t, n, "Edit test note");
    }

    private TestResult current(int row, int col) {
        String key = TestResult.key(endpointId, roleIds.get(col - 1), categories.get(row).id());
        return ctx.model().read(() -> ctx.model().test(key));
    }

    private void apply(TestResult before, TestResult after, String label) {
        ProjectModel m = ctx.model();
        String key = after.key();
        m.write(() -> m.putTest(after));
        ctx.undo.push(label, () -> m.write(() -> {
            if (before == null) m.removeTest(key);
            else m.putTest(before);
        }), () -> m.write(() -> m.putTest(after)));
        model.fireTableDataChanged();
        ctx.refresher.flushNow();
    }

    public javax.swing.table.TableModel tableModel() { return model; }

    public void refresh() {
        if (!table.isEditing()) model.fireTableDataChanged();
    }

    final class Model extends AbstractTableModel {
        @Override public int getRowCount() { return endpointId == null ? 0 : categories.size(); }
        @Override public int getColumnCount() { return 1 + roleIds.size(); }
        @Override public String getColumnName(int c) { return c == 0 ? "Category" : roleNames.get(c - 1); }
        @Override public Class<?> getColumnClass(int c) { return c == 0 ? String.class : TestStatus.class; }
        @Override public boolean isCellEditable(int r, int c) { return c > 0; }

        @Override
        public Object getValueAt(int r, int c) {
            if (c == 0) return categories.get(r).name();
            TestResult t = current(r, c);
            return t == null ? TestStatus.UNTESTED : t.status();
        }

        @Override
        public void setValueAt(Object v, int r, int c) {
            TestStatus s = (TestStatus) v;
            TestResult before = current(r, c);
            if (before == null && s == TestStatus.UNTESTED || before != null && before.status() == s) return;
            TestResult after = new TestResult(endpointId, roleIds.get(c - 1), categories.get(r).id(), s, before == null ? "" : before.note(),
                    before == null ? List.of() : before.evidenceRecordIds(), s == TestStatus.FINDING ? (before != null && before.severity() != null
                    ? before.severity() : Severity.MEDIUM) : null, System.currentTimeMillis());
            apply(before, after, "Set test status");
        }
    }
}
