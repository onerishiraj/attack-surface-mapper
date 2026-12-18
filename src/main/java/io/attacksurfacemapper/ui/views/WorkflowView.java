package io.attacksurfacemapper.ui.views;

import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.graph.Projections;
import io.attacksurfacemapper.layout.Scene;
import io.attacksurfacemapper.model.ChangeKind;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.model.Recording;
import io.attacksurfacemapper.ui.UiContext;
import io.attacksurfacemapper.ui.graph.GraphView;

import javax.swing.DefaultComboBoxModel;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Workflow graph. With a recording selected: ordered transitions captured while the operator recorded that flow
 * (concurrent steps dashed). Without: observed relationships only (links, redirects, manual) — never inferred
 * request order.
 */
public final class WorkflowView extends GraphView {
    private record Choice(String id, String label) {
        @Override public String toString() { return label; }
    }

    private final JComboBox<Choice> picker = new JComboBox<>();
    private boolean updating;

    public WorkflowView(UiContext ctx) {
        super(ctx);
        options.maxNodes = 600;
        toolbar.add(new JLabel("Show"));
        picker.getAccessibleContext().setAccessibleName("Workflow source");
        picker.addActionListener(e -> {
            if (updating) return;
            Choice c = (Choice) picker.getSelectedItem();
            options.recordingId = c == null ? null : c.id();
            rebuild();
        });
        toolbar.add(picker);
        JCheckBox heuristic = new JCheckBox("Include heuristic relations", false);
        heuristic.setToolTipText("Adds Referer and temporal relations (dashed). These are inferences, not proof of a workflow.");
        heuristic.addActionListener(e -> {
            options.includeHeuristic = heuristic.isSelected();
            rebuild();
        });
        toolbar.add(heuristic);
        reloadRecordings();
    }

    private void reloadRecordings() {
        ProjectModel m = ctx.model();
        List<Recording> recs = m.read(() -> m.recordings().stream().sorted(Comparator.comparingLong((Recording r) -> -r.started)).toList());
        DefaultComboBoxModel<Choice> model = new DefaultComboBoxModel<>();
        model.addElement(new Choice(null, "Observed relationships (all)"));
        Choice selected = model.getElementAt(0);
        for (Recording r : recs) {
            Choice c = new Choice(r.id, "Recording: " + r.name + " (" + r.steps.size() + " steps" + (r.state == Recording.State.RECORDING ? ", recording" : "") + ")");
            model.addElement(c);
            if (Objects.equals(r.id, options.recordingId)) selected = c;
        }
        updating = true;
        picker.setModel(model);
        picker.setSelectedItem(selected);
        updating = false;
        options.recordingId = selected.id();
    }

    @Override public String id() { return "workflow"; }
    @Override public String title() { return "Workflow"; }

    @Override
    public void refresh(Set<ChangeKind> kinds) {
        if (kinds.contains(ChangeKind.RECORDINGS) || kinds.contains(ChangeKind.PROJECT)) reloadRecordings();
        super.refresh(kinds);
    }

    @Override
    protected boolean affectedBy(Set<ChangeKind> kinds) {
        return super.affectedBy(kinds) || kinds.contains(ChangeKind.RECORDINGS);
    }

    @Override
    protected Scene project(ProjectModel m, EndpointFilter f, Projections.Options o, Projections.TextMeasure tm) {
        return Projections.workflow(m, f, o, tm);
    }
}
