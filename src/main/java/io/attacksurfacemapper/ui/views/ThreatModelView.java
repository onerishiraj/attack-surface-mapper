package io.attacksurfacemapper.ui.views;

import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.model.ChangeKind;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.security.Scenario;
import io.attacksurfacemapper.security.ScenarioEngine;
import io.attacksurfacemapper.ui.UiContext;
import io.attacksurfacemapper.ui.View;
import io.attacksurfacemapper.ui.WrapLayout;

import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Project-wide list of test ideas: every filtered endpoint × scenario, with OWASP and confidence filters and counts per
 * category. Selecting a row selects the endpoint and opens its Security tab in the inspector.
 */
public final class ThreatModelView implements View {
    public record Row(Scenario scenario, String endpointLabel, boolean dismissed) {}

    private final UiContext ctx;
    private List<Row> all = List.of();
    private List<Row> rows = List.of();
    private final Model model = new Model();
    private final JTable table = new JTable(model);
    private final JPanel panel = new JPanel(new BorderLayout());
    private final JComboBox<Object> owasp = new JComboBox<>();
    private final JComboBox<Object> confidence = new JComboBox<>(new Object[]{"Any signal", Scenario.Confidence.HIGH, Scenario.Confidence.MEDIUM, Scenario.Confidence.LOW});
    private final JCheckBox showDismissed = new JCheckBox("Show dismissed");
    private final JLabel summary = new JLabel(" ");
    private EndpointFilter filter = new EndpointFilter();
    private int generation;

    public ThreatModelView(UiContext ctx) {
        this.ctx = ctx;
        owasp.addItem("All OWASP categories");
        for (Scenario.Owasp o : Scenario.Owasp.values()) owasp.addItem(o);
        owasp.getAccessibleContext().setAccessibleName("OWASP category filter");
        confidence.getAccessibleContext().setAccessibleName("Signal strength filter");
        owasp.addActionListener(e -> applyFilters());
        confidence.addActionListener(e -> applyFilters());
        showDismissed.addActionListener(e -> applyFilters());
        table.setAutoCreateRowSorter(true);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        DefaultTableCellRenderer r = new DefaultTableCellRenderer();
        r.putClientProperty("html.disable", Boolean.TRUE);
        table.setDefaultRenderer(Object.class, r);
        table.getAccessibleContext().setAccessibleName("Threat model: test ideas per endpoint");
        table.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            int v = table.getSelectedRow();
            if (v < 0) return;
            Row row = rows.get(table.convertRowIndexToModel(v));
            ctx.selection.select(this, row.scenario().endpointId());
            io.attacksurfacemapper.ui.Workspace w = (io.attacksurfacemapper.ui.Workspace) javax.swing.SwingUtilities.getAncestorOfClass(io.attacksurfacemapper.ui.Workspace.class, panel);
            if (w != null) {
                w.inspector().show(row.scenario().endpointId());
                w.inspector().selectTab("Security");
                w.inspector().security().select(row.scenario().ruleId());
            }
        });
        JPanel top = new JPanel(new WrapLayout(FlowLayout.LEFT, 6, 3));
        top.add(owasp);
        top.add(confidence);
        top.add(showDismissed);
        top.add(summary);
        panel.add(top, BorderLayout.NORTH);
        panel.add(new JScrollPane(table), BorderLayout.CENTER);
        panel.add(io.attacksurfacemapper.ui.Ui.muted("  Test ideas derived offline from observed traffic. They are not findings and nothing is sent to the target.",
                ctx.theme()), BorderLayout.SOUTH);
    }

    @Override public String id() { return "threats"; }
    @Override public String title() { return "Threat model"; }
    @Override public JComponent component() { return panel; }

    @Override
    public void setFilter(EndpointFilter f) {
        filter = f;
        reload();
    }

    @Override
    public void refresh(Set<ChangeKind> kinds) {
        if (kinds.contains(ChangeKind.ENDPOINTS) || kinds.contains(ChangeKind.ANNOTATIONS) || kinds.contains(ChangeKind.PROJECT)
                || kinds.contains(ChangeKind.ROLES)) reload();
    }

    @Override public void selectionChanged(Object source) {}

    @Override
    public String counts() {
        return rows.size() + " of " + all.size() + " test ideas";
    }

    public List<Row> rows() { return rows; }

    /** Builds all rows for the filtered endpoints (dismissed included, flagged). Call without holding the lock. */
    public static List<Row> build(ProjectModel m, EndpointFilter f) {
        return m.read(() -> {
            List<Row> out = new ArrayList<>();
            ScenarioEngine.Context c = ScenarioEngine.Context.of(m);
            for (Endpoint e : m.endpoints()) {
                if (!f.matches(m, e)) continue;
                Set<String> dismissed = m.annotation(e.id()).dismissed();
                String label = e.method() + " " + e.origin().label() + e.displayPath();
                for (Scenario s : ScenarioEngine.evaluate(m, e, c)) out.add(new Row(s, label, dismissed.contains(s.ruleId())));
            }
            out.sort(Comparator.comparing((Row r) -> -r.scenario().confidence().ordinal())
                    .thenComparing(r -> r.scenario().owasp().ordinal()).thenComparing(Row::endpointLabel).thenComparing(r -> r.scenario().ruleId()));
            return out;
        });
    }

    private Runnable countsListener = () -> {};

    @Override
    public void setCountsListener(Runnable listener) { this.countsListener = listener == null ? () -> {} : listener; }

    private void reload() {
        int gen = ++generation;
        EndpointFilter f = filter.copy(); // the UI may change its filter while the build runs
        summary.setText("Analysing…");
        ctx.layout(() -> {
            List<Row> built = build(ctx.model(), f);
            javax.swing.SwingUtilities.invokeLater(() -> {
                if (gen != generation) return;
                all = built;
                applyFilters();
                countsListener.run();
            });
        });
    }

    private void applyFilters() {
        Object o = owasp.getSelectedItem();
        Object c = confidence.getSelectedItem();
        List<Row> out = new ArrayList<>();
        Map<Scenario.Owasp, Integer> perCat = new EnumMap<>(Scenario.Owasp.class);
        for (Row r : all) {
            if (r.dismissed() && !showDismissed.isSelected()) continue;
            if (o instanceof Scenario.Owasp ow && r.scenario().owasp() != ow) continue;
            if (c instanceof Scenario.Confidence cf && r.scenario().confidence() != cf) continue;
            out.add(r);
            perCat.merge(r.scenario().owasp(), 1, Integer::sum);
        }
        rows = out;
        model.fireTableDataChanged();
        StringBuilder b = new StringBuilder(rows.size() + " test ideas");
        perCat.forEach((k, v) -> b.append(" · ").append(k.name()).append(' ').append(v));
        summary.setText(b.toString());
    }

    private final class Model extends AbstractTableModel {
        private final String[] cols = {"Signal", "OWASP", "API Top 10", "Scenario", "Endpoint", "Checklist"};

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }

        @Override
        public Class<?> getColumnClass(int c) { return String.class; }

        @Override
        public Object getValueAt(int r, int c) {
            Row row = rows.get(r);
            Scenario s = row.scenario();
            return switch (c) {
                case 0 -> s.confidence().ordinal() + 1 + " " + s.confidence();
                case 1 -> s.owasp().label();
                case 2 -> s.api() == null ? "" : s.api();
                case 3 -> s.title() + (row.dismissed() ? " (dismissed)" : "");
                case 4 -> row.endpointLabel();
                default -> s.categoryId();
            };
        }
    }
}
