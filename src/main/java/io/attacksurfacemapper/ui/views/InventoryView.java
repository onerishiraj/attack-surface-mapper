package io.attacksurfacemapper.ui.views;

import io.attacksurfacemapper.assessment.TestResult;
import io.attacksurfacemapper.assessment.TestStatus;
import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.model.ChangeKind;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.FunctionGroup;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.ui.SelectionModel;
import io.attacksurfacemapper.ui.Theme;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.View;

import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.RowSorter;
import javax.swing.SortOrder;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.Component;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.StringJoiner;
import java.util.TreeMap;

/** Sortable endpoint inventory. Rows are immutable snapshots taken under the model read lock. */
public final class InventoryView implements View {
    public record Row(String id, String method, String origin, String path, String kind, String evidence, String statuses,
                      Integer lastStatus, long count, long lastSeen, int params, String groups, String tests, String tags,
                      boolean bookmarked, boolean stateChanging) {}

    static final String[] COLUMNS = {"Method", "Origin", "Path", "Kind", "Evidence", "Statuses", "Hits", "Last seen", "Params",
            "Function", "Tests", "Tags"};

    private final ProjectModel model;
    private final SelectionModel selection;
    private final Theme theme;
    private final Model tableModel = new Model();
    private final JTable table = new JTable(tableModel);
    private final JScrollPane scroll = new JScrollPane(table);
    private EndpointFilter filter = new EndpointFilter();
    /** Runs the snapshot off the Swing thread (the UI's layout executor); results are applied back on the EDT. */
    private final java.util.function.Consumer<Runnable> worker;
    private int generation;
    private int applied;
    private Runnable countsListener = () -> {};
    private boolean adjusting;
    private int total;

    public InventoryView(ProjectModel model, SelectionModel selection, Theme theme, java.util.function.Consumer<Runnable> worker) {
        this.worker = worker;
        this.model = model;
        this.selection = selection;
        this.theme = theme;
        table.setAutoCreateRowSorter(false);
        TableRowSorter<Model> sorter = new TableRowSorter<>(tableModel);
        sorter.setComparator(6, Comparator.comparingLong(o -> (Long) o));
        sorter.setComparator(7, Comparator.comparingLong(o -> (Long) o));
        sorter.setComparator(8, Comparator.comparingInt(o -> (Integer) o));
        sorter.setSortKeys(List.of(new RowSorter.SortKey(1, SortOrder.ASCENDING), new RowSorter.SortKey(2, SortOrder.ASCENDING)));
        table.setRowSorter(sorter);
        table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        table.setFillsViewportHeight(true);
        table.getAccessibleContext().setAccessibleName("Endpoint inventory");
        int[] widths = {64, 180, 340, 70, 90, 120, 56, 80, 56, 140, 110, 120};
        for (int i = 0; i < widths.length; i++) table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        table.setDefaultRenderer(Object.class, new Renderer());
        table.setDefaultRenderer(Long.class, new Renderer());
        table.setDefaultRenderer(Integer.class, new Renderer());
        table.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting() || adjusting) return;
            int[] rows = table.getSelectedRows();
            Set<String> ids = new LinkedHashSet<>();
            String primary = null;
            for (int r : rows) {
                String id = tableModel.rows.get(table.convertRowIndexToModel(r)).id();
                ids.add(id);
                if (primary == null || r == table.getSelectionModel().getLeadSelectionIndex()) primary = id;
            }
            if (!ids.isEmpty()) selection.select(this, ids, primary);
        });
        reload();
    }

    /** Adds a right-click menu for the row under the pointer (the row is selected first). */
    public void setRowMenu(java.util.function.Function<String, javax.swing.JPopupMenu> menu) {
        table.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override public void mousePressed(java.awt.event.MouseEvent e) { maybe(e); }
            @Override public void mouseReleased(java.awt.event.MouseEvent e) { maybe(e); }

            private void maybe(java.awt.event.MouseEvent e) {
                if (!e.isPopupTrigger()) return;
                int r = table.rowAtPoint(e.getPoint());
                if (r < 0) return;
                if (!table.isRowSelected(r)) table.setRowSelectionInterval(r, r);
                javax.swing.JPopupMenu p = menu.apply(tableModel.rows.get(table.convertRowIndexToModel(r)).id());
                if (p != null) p.show(table, e.getX(), e.getY());
            }
        });
    }

    public JTable table() { return table; }

    @Override public String id() { return "inventory"; }
    @Override public String title() { return "Inventory"; }
    @Override public JComponent component() { return scroll; }

    @Override
    public void setFilter(EndpointFilter f) {
        this.filter = f;
        reload();
    }

    @Override
    public void refresh(Set<ChangeKind> kinds) {
        if (kinds.contains(ChangeKind.ENDPOINTS) || kinds.contains(ChangeKind.ANNOTATIONS) || kinds.contains(ChangeKind.GROUPS)
                || kinds.contains(ChangeKind.TESTS) || kinds.contains(ChangeKind.PROJECT)) reload();
    }

    @Override
    public void setCountsListener(Runnable listener) { this.countsListener = listener == null ? () -> {} : listener; }

    @Override
    public String counts() {
        return tableModel.rows.size() + " of " + total + " endpoints";
    }

    public List<Row> rows() { return List.copyOf(tableModel.rows); }

    /** Rebuilds the rows in the background; only the newest request is applied, on the EDT. */
    void reload() {
        int gen = ++generation;
        EndpointFilter f = filter.copy(); // the UI may change its filter while the snapshot runs
        worker.accept(() -> {
            List<Row> rows;
            int count;
            try {
                rows = model.read(() -> snapshot(model, f));
                count = model.read(model::endpointCount);
            } catch (RuntimeException ex) {
                io.attacksurfacemapper.util.Log.error("Inventory refresh failed", ex);
                javax.swing.SwingUtilities.invokeLater(() -> { if (gen == generation) applied = gen; });
                return;
            }
            javax.swing.SwingUtilities.invokeLater(() -> apply(gen, rows, count));
        });
    }

    private void apply(int gen, List<Row> rows, int count) {
        if (gen != generation) return; // a newer reload is on its way
        total = count;
        Set<String> sel = selection.selected();
        adjusting = true;
        try {
            tableModel.setRows(rows);
            restoreSelection(sel);
        } finally {
            adjusting = false;
            applied = gen;
        }
        countsListener.run();
    }

    /** True when the table shows the result of the latest reload (call on the EDT). */
    public boolean settled() { return applied == generation; }

    public static List<Row> snapshot(ProjectModel m, EndpointFilter f) {
        Map<String, List<String>> groupsByEndpoint = new HashMap<>();
        for (FunctionGroup g : m.groups()) {
            g.members.forEach((id, mem) -> {
                if (g.contains(id)) groupsByEndpoint.computeIfAbsent(id, k -> new ArrayList<>())
                        .add(g.name + (mem.status() == FunctionGroup.MemberStatus.SUGGESTED ? "?" : ""));
            });
        }
        Map<String, Map<TestStatus, Integer>> testsByEndpoint = new HashMap<>();
        for (TestResult t : m.tests()) {
            if (t.status() == TestStatus.UNTESTED) continue;
            testsByEndpoint.computeIfAbsent(t.endpointId(), k -> new TreeMap<>()).merge(t.status(), 1, Integer::sum);
        }
        List<Row> rows = new ArrayList<>();
        for (Endpoint e : m.endpoints()) {
            if (!f.matches(m, e)) continue;
            var a = m.annotation(e.id());
            rows.add(new Row(e.id(), e.method(), e.origin().label(), e.displayPath(), e.resourceKind().label(),
                    e.evidence().label(), statusSummary(e), e.lastStatus(), e.count(), e.lastSeen(), e.params().size(),
                    String.join(", ", groupsByEndpoint.getOrDefault(e.id(), List.of())),
                    testSummary(testsByEndpoint.get(e.id())), String.join(" ", a.tags().stream().map(t -> "#" + t).toList()),
                    a.bookmarked(), e.stateChanging()));
        }
        return rows;
    }

    static String statusSummary(Endpoint e) {
        StringJoiner j = new StringJoiner(" ");
        e.statusCounts().forEach((s, n) -> j.add((s == Endpoint.NO_RESPONSE ? "none" : String.valueOf(s)) + (n > 1 ? "×" + n : "")));
        return j.toString();
    }

    static String testSummary(Map<TestStatus, Integer> m) {
        if (m == null || m.isEmpty()) return "untested";
        StringJoiner j = new StringJoiner(", ");
        m.forEach((s, n) -> j.add(n + " " + s.label().toLowerCase(java.util.Locale.ROOT)));
        return j.toString();
    }

    private void restoreSelection(Set<String> ids) {
        table.clearSelection();
        if (ids.isEmpty()) return;
        for (int i = 0; i < tableModel.rows.size(); i++) {
            if (ids.contains(tableModel.rows.get(i).id())) {
                int v = table.convertRowIndexToView(i);
                if (v >= 0) table.getSelectionModel().addSelectionInterval(v, v);
            }
        }
    }

    @Override
    public void selectionChanged(Object source) {
        if (source == this) return;
        adjusting = true;
        try {
            restoreSelection(selection.selected());
            reveal(selection.primary());
        } finally {
            adjusting = false;
        }
    }

    @Override
    public void reveal(String nodeId) {
        if (nodeId == null) return;
        for (int i = 0; i < tableModel.rows.size(); i++) {
            if (tableModel.rows.get(i).id().equals(nodeId)) {
                int v = table.convertRowIndexToView(i);
                if (v >= 0) table.scrollRectToVisible(table.getCellRect(v, 0, true));
                return;
            }
        }
    }

    final class Model extends AbstractTableModel {
        List<Row> rows = List.of();

        void setRows(List<Row> r) {
            rows = r;
            fireTableDataChanged();
        }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return COLUMNS.length; }
        @Override public String getColumnName(int c) { return COLUMNS[c]; }

        @Override
        public Class<?> getColumnClass(int c) {
            return switch (c) {
                case 6, 7 -> Long.class;
                case 8 -> Integer.class;
                default -> String.class;
            };
        }

        @Override
        public Object getValueAt(int r, int c) {
            Row x = rows.get(r);
            return switch (c) {
                case 0 -> x.method();
                case 1 -> x.origin();
                case 2 -> (x.bookmarked() ? "★ " : "") + x.path();
                case 3 -> x.kind();
                case 4 -> x.evidence();
                case 5 -> x.statuses();
                case 6 -> x.count();
                case 7 -> x.lastSeen();
                case 8 -> x.params();
                case 9 -> x.groups();
                case 10 -> x.tests();
                default -> x.tags();
            };
        }
    }

    final class Renderer extends DefaultTableCellRenderer {
        Renderer() {
            putClientProperty("html.disable", Boolean.TRUE);
        }

        @Override
        public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean focus, int row, int col) {
            Object shown = col == 7 && v instanceof Long l ? Ui.shortTime(l) : v;
            JLabel l = (JLabel) super.getTableCellRendererComponent(t, shown, sel, focus, row, col);
            l.setHorizontalAlignment(col == 6 || col == 8 ? RIGHT : LEFT);
            if (!sel && col == 0) l.setForeground(theme.method(String.valueOf(v)));
            else if (!sel && col == 5) {
                Row x = tableModel.rows.get(t.convertRowIndexToModel(row));
                l.setForeground(theme.status(x.lastStatus()));
            } else if (!sel) l.setForeground(t.getForeground());
            if (col == 2) {
                Row x = tableModel.rows.get(t.convertRowIndexToModel(row));
                l.setToolTipText(x.method() + " " + x.origin() + x.path());
            } else l.setToolTipText(null);
            return l;
        }
    }
}
