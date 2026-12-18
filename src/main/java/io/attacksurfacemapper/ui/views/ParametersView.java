package io.attacksurfacemapper.ui.views;

import io.attacksurfacemapper.domain.ParamLocation;
import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.model.ChangeKind;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.ParamStats;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.ui.UiContext;
import io.attacksurfacemapper.ui.View;

import javax.swing.JComponent;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/** Parameter inventory across the filtered endpoints. Sensitive parameter values are never shown or stored. */
public final class ParametersView implements View {
    private List<Row> rows = List.of();
    public record Row(ParamLocation location, String name, List<String> endpointIds, long seen, Set<String> types, boolean sensitive,
                      Set<String> samples) {}

    private final UiContext ctx;
    private final Model model = new Model();
    private final JTable table = new JTable(model);
    private final JScrollPane scroll = new JScrollPane(table);
    private EndpointFilter filter = new EndpointFilter();

    public ParametersView(UiContext ctx) {
        this.ctx = ctx;
        table.setAutoCreateRowSorter(true);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        DefaultTableCellRenderer r = new DefaultTableCellRenderer();
        r.putClientProperty("html.disable", Boolean.TRUE);
        table.setDefaultRenderer(Object.class, r);
        table.getAccessibleContext().setAccessibleName("Parameter inventory");
        table.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            int v = table.getSelectedRow();
            if (v < 0) return;
            Row row = rows.get(table.convertRowIndexToModel(v));
            ctx.selection.select(this, new LinkedHashSet<>(row.endpointIds()), row.endpointIds().get(0));
        });
    }

    @Override public String id() { return "parameters"; }
    @Override public String title() { return "Parameters"; }
    @Override public JComponent component() { return scroll; }

    @Override
    public void setFilter(EndpointFilter f) {
        filter = f;
        reload();
    }

    @Override
    public void refresh(Set<ChangeKind> kinds) {
        if (kinds.contains(ChangeKind.ENDPOINTS) || kinds.contains(ChangeKind.PROJECT)) reload();
    }

    @Override public void selectionChanged(Object source) {}

    @Override
    public String counts() {
        return rows.size() + " distinct parameters";
    }

    public List<Row> rows() { return rows; }

    public static List<Row> build(ProjectModel m, EndpointFilter f) {
        Map<String, Object[]> agg = new TreeMap<>();
        for (Endpoint e : m.endpoints()) {
            if (!f.matches(m, e)) continue;
            for (ParamStats p : e.params()) {
                Object[] a = agg.computeIfAbsent(p.location().name() + "\u0000" + p.name(),
                        k -> new Object[]{p.location(), p.name(), new ArrayList<String>(), new long[1], new TreeSet<String>(), new boolean[1], new TreeSet<String>()});
                @SuppressWarnings("unchecked") List<String> eps = (List<String>) a[2];
                eps.add(e.id());
                ((long[]) a[3])[0] += p.seen();
                @SuppressWarnings("unchecked") Set<String> types = (Set<String>) a[4];
                types.addAll(p.types());
                ((boolean[]) a[5])[0] |= p.sensitive();
                @SuppressWarnings("unchecked") Set<String> samples = (Set<String>) a[6];
                if (!p.sensitive() && samples.size() < 5) samples.addAll(p.samples().stream().limit(5 - samples.size()).toList());
            }
        }
        List<Row> out = new ArrayList<>();
        for (Object[] a : agg.values()) {
            @SuppressWarnings("unchecked") List<String> eps = (List<String>) a[2];
            @SuppressWarnings("unchecked") Set<String> types = (Set<String>) a[4];
            @SuppressWarnings("unchecked") Set<String> samples = (Set<String>) a[6];
            boolean sensitive = ((boolean[]) a[5])[0];
            out.add(new Row((ParamLocation) a[0], (String) a[1], eps, ((long[]) a[3])[0], types, sensitive, sensitive ? Set.of() : samples));
        }
        return out;
    }

    void reload() {
        EndpointFilter f = filter;
        rows = ctx.model().read(() -> build(ctx.model(), f));
        model.fireTableDataChanged();
    }

    final class Model extends AbstractTableModel {
        final String[] cols = {"Location", "Name", "Endpoints", "Seen", "Types", "Sensitive", "Example values"};

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }

        @Override
        public Class<?> getColumnClass(int c) {
            return c == 2 ? Integer.class : c == 3 ? Long.class : String.class;
        }

        @Override
        public Object getValueAt(int r, int c) {
            Row x = rows.get(r);
            return switch (c) {
                case 0 -> x.location().label();
                case 1 -> x.name();
                case 2 -> x.endpointIds().size();
                case 3 -> x.seen();
                case 4 -> String.join("/", x.types());
                case 5 -> x.sensitive() ? "yes (values not stored)" : "";
                default -> String.join(", ", x.samples());
            };
        }
    }
}
