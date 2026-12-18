package io.attacksurfacemapper.ui.views;

import io.attacksurfacemapper.assessment.AccessMatrix;
import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.model.ChangeKind;
import io.attacksurfacemapper.ui.Theme;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;
import io.attacksurfacemapper.ui.View;

import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.FlowLayout;
import java.util.List;
import java.util.Set;

/**
 * Endpoint × role table of what each role was observed to receive. Built only from explicitly attributed traffic;
 * differences are prompts for manual verification, never findings.
 */
public final class AccessMatrixView implements View {
    private AccessMatrix.Result result = new AccessMatrix.Result(List.of(), List.of(), List.of());
    private List<AccessMatrix.Row> rows = List.of();
    private final UiContext ctx;
    private final JPanel root = new JPanel(new BorderLayout());
    private final Model model = new Model();
    private final JTable table = new JTable(model);
    private final JCheckBox onlyDiffer = new JCheckBox("Only rows where roles differ");
    private final JCheckBox onlyObserved = new JCheckBox("Only rows with role observations", true);
    private EndpointFilter filter = new EndpointFilter();
    private boolean adjusting;

    public AccessMatrixView(UiContext ctx) {
        this.ctx = ctx;
        JPanel top = new JPanel(new io.attacksurfacemapper.ui.WrapLayout(FlowLayout.LEFT, 8, 3));
        top.add(Ui.muted("Only traffic attributed to a role (\"Acting as\" or a role recording) is shown. Differences need manual verification.", ctx.theme()));
        top.add(onlyDiffer);
        top.add(onlyObserved);
        onlyDiffer.addActionListener(e -> reload());
        onlyObserved.addActionListener(e -> reload());
        root.add(top, BorderLayout.NORTH);
        root.add(new JScrollPane(table), BorderLayout.CENTER);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setDefaultRenderer(Object.class, new Renderer());
        table.getAccessibleContext().setAccessibleName("Role access matrix");
        table.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting() || adjusting) return;
            int r = table.getSelectedRow();
            if (r >= 0) ctx.selection.select(this, rows.get(table.convertRowIndexToModel(r)).endpointId());
        });
        table.setAutoCreateRowSorter(true);
    }

    @Override public String id() { return "access"; }
    @Override public String title() { return "Access matrix"; }
    @Override public JComponent component() { return root; }

    @Override
    public void setFilter(EndpointFilter f) {
        filter = f;
        reload();
    }

    @Override
    public void refresh(Set<ChangeKind> kinds) {
        if (kinds.contains(ChangeKind.ENDPOINTS) || kinds.contains(ChangeKind.ROLES) || kinds.contains(ChangeKind.TESTS)
                || kinds.contains(ChangeKind.PROJECT)) reload();
    }

    public List<AccessMatrix.Row> rows() { return rows; }

    void reload() {
        EndpointFilter f = filter;
        result = ctx.model().read(() -> AccessMatrix.build(ctx.model(), f));
        rows = result.rows().stream()
                .filter(r -> !onlyDiffer.isSelected() || r.rolesDiffer())
                .filter(r -> !onlyObserved.isSelected() || r.cells().values().stream().anyMatch(c -> c.signal() != AccessMatrix.Signal.NOT_OBSERVED))
                .toList();
        adjusting = true;
        model.fireTableStructureChanged();
        var cm = table.getColumnModel();
        if (cm.getColumnCount() >= 3) {
            cm.getColumn(0).setPreferredWidth(70);
            cm.getColumn(0).setMaxWidth(90);
            cm.getColumn(1).setPreferredWidth(360);
            cm.getColumn(2).setPreferredWidth(60);
            cm.getColumn(2).setMaxWidth(80);
            for (int i = 3; i < cm.getColumnCount(); i++) cm.getColumn(i).setPreferredWidth(170);
        }
        adjusting = false;
    }

    @Override
    public void selectionChanged(Object source) {
        if (source == this) return;
        String id = ctx.selection.primary();
        adjusting = true;
        table.clearSelection();
        for (int i = 0; i < rows.size(); i++) {
            if (rows.get(i).endpointId().equals(id)) {
                int v = table.convertRowIndexToView(i);
                table.getSelectionModel().setSelectionInterval(v, v);
                table.scrollRectToVisible(table.getCellRect(v, 0, true));
            }
        }
        adjusting = false;
    }

    @Override
    public String counts() {
        return rows.size() + " endpoints × " + result.roleIds().size() + " roles";
    }

    final class Model extends AbstractTableModel {
        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return 3 + result.roleIds().size(); }

        @Override
        public String getColumnName(int c) {
            if (c == 0) return "Method";
            if (c == 1) return "Endpoint";
            if (c == 2) return "Differs";
            return result.roleNames().get(c - 3);
        }

        @Override
        public Object getValueAt(int r, int c) {
            AccessMatrix.Row row = rows.get(r);
            if (c == 0) return row.method();
            if (c == 1) return row.origin() + row.path();
            if (c == 2) return row.rolesDiffer() ? "yes" : "";
            return row.cells().get(result.roleIds().get(c - 3));
        }
    }

    final class Renderer extends DefaultTableCellRenderer {
        Renderer() {
            putClientProperty("html.disable", Boolean.TRUE);
        }

        @Override
        public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean f, int r, int c) {
            if (v instanceof AccessMatrix.Cell cell) {
                String test = cell.authzTest() == null ? "" : "  [authz: " + cell.authzTest().label().toLowerCase() + "]";
                JLabel l = (JLabel) super.getTableCellRendererComponent(t, label(cell.signal()) + " · " + cell.text() + test, sel, f, r, c);
                if (!sel) l.setForeground(color(cell.signal()));
                return l;
            }
            JLabel l = (JLabel) super.getTableCellRendererComponent(t, v, sel, f, r, c);
            if (!sel) l.setForeground(c == 0 ? ctx.theme().method(String.valueOf(v)) : c == 2 ? Theme.hex(0xD9A400) : t.getForeground());
            return l;
        }

        private String label(AccessMatrix.Signal s) {
            return switch (s) {
                case NOT_OBSERVED -> "—";
                case ALLOWED -> "allowed";
                case DENIED -> "denied";
                case REDIRECTED -> "redirected";
                case MIXED -> "mixed";
                case LOGIN_LIKE -> "login page?";
                case ERROR -> "error";
                case NO_RESPONSE -> "no response";
            };
        }

        private Color color(AccessMatrix.Signal s) {
            return switch (s) {
                case ALLOWED -> Theme.hex(0x2EB67D);
                case DENIED -> Theme.hex(0xE5534B);
                case MIXED, LOGIN_LIKE -> Theme.hex(0xD9A400);
                case REDIRECTED -> Theme.hex(0x3D8BFD);
                default -> ctx.theme().muted;
            };
        }
    }
}
