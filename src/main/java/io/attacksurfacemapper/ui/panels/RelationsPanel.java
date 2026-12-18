package io.attacksurfacemapper.ui.panels;

import io.attacksurfacemapper.model.Confidence;
import io.attacksurfacemapper.model.Edge;
import io.attacksurfacemapper.model.EdgeType;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.EvidenceRef;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.domain.Provenance;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;
import io.attacksurfacemapper.ui.dialogs.EndpointPicker;

import javax.swing.JButton;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.List;
import java.util.Locale;

/** Relationships of one endpoint with evidence and the operator's decisions (confirm, reject, restore, manual). */
public final class RelationsPanel extends JPanel {
    private String endpointId;
    private List<Edge> edges = List.of();
    private final UiContext ctx;
    private final Model model = new Model();
    private final JTable table = new JTable(model);
    private final JTextArea details = new JTextArea(6, 20);
    private final JButton confirm, reject, restore, remove;

    public RelationsPanel(UiContext ctx) {
        super(new BorderLayout());
        this.ctx = ctx;
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        table.getAccessibleContext().setAccessibleName("Relationships of the selected endpoint");
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) showDetails();
        });
        details.setEditable(false);
        details.getAccessibleContext().setAccessibleName("Relationship evidence");
        details.setLineWrap(true);
        details.setWrapStyleWord(true);
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), new JScrollPane(details));
        split.setResizeWeight(0.6);
        split.setBorder(null);
        add(split, BorderLayout.CENTER);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 3));
        confirm = Ui.button("Confirm", "Mark this relationship as verified by you (drawn solid)", e -> decide(true, Edge.State.ACTIVE));
        reject = Ui.button("Reject", "Mark as wrong: hidden from maps, kept for the record", e -> decide(false, Edge.State.REJECTED));
        restore = Ui.button("Restore", "Undo a rejection", e -> decide(false, Edge.State.ACTIVE));
        remove = Ui.button("Delete", "Delete a manual relationship", e -> removeManual());
        buttons.add(confirm);
        buttons.add(reject);
        buttons.add(restore);
        buttons.add(remove);
        buttons.add(Ui.button("Add…", "Add a manual relationship from this endpoint", e -> addManual()));
        add(buttons, BorderLayout.SOUTH);
        updateButtons();
    }

    public void show(String endpointId) {
        this.endpointId = endpointId;
        reload();
    }

    public void reload() {
        String sel = selected() == null ? null : selected().id();
        edges = endpointId == null ? List.of() : ctx.model().read(() -> ctx.model().edgesOf(endpointId));
        model.fireTableDataChanged();
        int[] widths = {22, 130, 230, 80, 44, 110};
        for (int i = 0; i < widths.length && i < table.getColumnCount(); i++) table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        table.getColumnModel().getColumn(0).setMaxWidth(28);
        if (sel != null) select(sel);
        showDetails();
    }

    public boolean select(String edgeId) {
        for (int i = 0; i < edges.size(); i++) {
            if (edges.get(i).id().equals(edgeId)) {
                table.getSelectionModel().setSelectionInterval(i, i);
                table.scrollRectToVisible(table.getCellRect(i, 0, true));
                return true;
            }
        }
        return false;
    }

    public List<Edge> edges() { return edges; }

    /** Applies a decision to the selected relationship (same as the buttons). */
    public void reject() { decide(false, Edge.State.REJECTED); }
    public void confirmSelected() { decide(true, Edge.State.ACTIVE); }

    private Edge selected() {
        int r = table.getSelectedRow();
        return r < 0 || r >= edges.size() ? null : edges.get(r);
    }

    private String name(String id) {
        Endpoint e = ctx.model().read(() -> ctx.model().endpoint(id));
        return e == null ? id : e.method() + " " + e.origin().label() + e.displayPath();
    }

    private String shortName(String id) {
        Endpoint e = ctx.model().read(() -> ctx.model().endpoint(id));
        Endpoint self = endpointId == null ? null : ctx.model().read(() -> ctx.model().endpoint(endpointId));
        if (e == null) return id;
        boolean same = self != null && self.origin().equals(e.origin());
        return e.method() + " " + (same ? "" : e.origin().label()) + e.displayPath();
    }

    private void showDetails() {
        Edge e = selected();
        updateButtons();
        if (e == null) {
            details.setText(edges.isEmpty() ? "No relationships recorded for this endpoint." : "Select a relationship to see its evidence.");
            return;
        }
        StringBuilder b = new StringBuilder();
        b.append(e.type().label()).append(e.heuristic() ? " (heuristic)" : "").append('\n');
        b.append(e.type().meaning()).append("\n\n");
        b.append("From: ").append(name(e.from())).append("\nTo:   ").append(name(e.to())).append('\n');
        b.append("Confidence: ").append(e.confidence().label()).append(e.promoted() ? " (confirmed by you)" : "")
                .append(" · seen ").append(e.count()).append("× · first ").append(Ui.time(e.firstSeen())).append(" · last ").append(Ui.time(e.lastSeen()))
                .append('\n');
        b.append("Sources: ").append(String.join(", ", e.provenance().stream().map(Provenance::label).toList())).append('\n');
        if (e.qualifier() != null && !e.qualifier().isEmpty()) b.append("Qualifier: ").append(e.qualifier()).append('\n');
        if (e.note() != null && !e.note().isEmpty()) b.append("Note: ").append(e.note()).append('\n');
        b.append("\nEvidence:\n");
        for (EvidenceRef r : e.evidence()) b.append("  ").append(Ui.time(r.time())).append("  ").append(r.text()).append('\n');
        details.setText(b.toString());
        details.setCaretPosition(0);
    }

    private void updateButtons() {
        Edge e = selected();
        confirm.setEnabled(e != null && !e.promoted() && e.state() == Edge.State.ACTIVE);
        reject.setEnabled(e != null && e.state() != Edge.State.REJECTED);
        restore.setEnabled(e != null && e.state() == Edge.State.REJECTED);
        remove.setEnabled(e != null && e.type() == EdgeType.MANUAL);
    }

    private void decide(boolean promote, Edge.State state) {
        Edge e = selected();
        if (e == null) return;
        ProjectModel m = ctx.model();
        String id = e.id();
        boolean wasPromoted = e.promoted();
        Edge.State wasState = e.state();
        m.write(() -> {
            if (promote) m.setEdgePromoted(id, true);
            m.setEdgeState(id, state);
        });
        ctx.undo.push(promote ? "Confirm relationship" : state == Edge.State.REJECTED ? "Reject relationship" : "Restore relationship",
                () -> m.write(() -> {
                    m.setEdgePromoted(id, wasPromoted);
                    m.setEdgeState(id, wasState);
                }), () -> m.write(() -> {
                    if (promote) m.setEdgePromoted(id, true);
                    m.setEdgeState(id, state);
                }));
        ctx.refresher.flushNow();
        reload();
    }

    private void removeManual() {
        Edge e = selected();
        if (e == null || e.type() != EdgeType.MANUAL) return;
        ProjectModel m = ctx.model();
        m.write(() -> m.removeEdge(e.id()));
        ctx.undo.push("Delete relationship", () -> m.write(() -> m.putEdge(e)), () -> m.write(() -> m.removeEdge(e.id())));
        ctx.refresher.flushNow();
        reload();
    }

    private void addManual() {
        if (endpointId == null) return;
        EndpointPicker p = new EndpointPicker(SwingUtilities.getWindowAncestor(this), ctx, "Relationship target");
        p.setVisible(true);
        String target = p.result();
        if (target == null || target.equals(endpointId)) return;
        String label = JOptionPane.showInputDialog(this, "Describe the relationship (for example \"approves order\")", "Manual relationship",
                JOptionPane.PLAIN_MESSAGE);
        if (label == null) return;
        ProjectModel m = ctx.model();
        long now = System.currentTimeMillis();
        String from = endpointId;
        Edge[] created = new Edge[1];
        m.write(() -> {
            created[0] = m.relate(EdgeType.MANUAL, from, target, null, Confidence.USER, now, new EvidenceRef(0, now, "added by operator"), Provenance.MANUAL);
            if (!label.isBlank()) m.setEdgeNote(created[0].id(), label.strip(), "");
        });
        String id = created[0].id();
        ctx.undo.push("Add relationship", () -> m.write(() -> m.removeEdge(id)), () -> m.write(() -> m.putEdge(created[0])));
        ctx.refresher.flushNow();
        reload();
        select(id);
    }

    final class Model extends AbstractTableModel {
        final String[] cols = {"", "Type", "Other endpoint", "Confidence", "Seen", "State"};

        @Override public int getRowCount() { return edges.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }

        @Override
        public Object getValueAt(int r, int c) {
            Edge e = edges.get(r);
            boolean out = e.from().equals(endpointId);
            return switch (c) {
                case 0 -> out ? "→" : "←";
                case 1 -> e.type().label() + (e.heuristic() ? " *" : "");
                case 2 -> shortName(out ? e.to() : e.from());
                case 3 -> e.confidence().label();
                case 4 -> e.count();
                default -> e.state().name().toLowerCase(Locale.ROOT) + (e.promoted() ? ", confirmed" : "");
            };
        }
    }
}
