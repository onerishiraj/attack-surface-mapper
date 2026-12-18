package io.attacksurfacemapper.ui.views;

import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.graph.Projections;
import io.attacksurfacemapper.layout.Scene;
import io.attacksurfacemapper.model.EdgeType;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.ui.UiContext;
import io.attacksurfacemapper.ui.graph.GraphView;

import javax.swing.JCheckBox;
import javax.swing.JLabel;
import java.util.EnumSet;
import java.util.List;

/**
 * Force-directed graph of how endpoints relate (links, redirects, recorded workflow steps, manual relations, and
 * optionally inferred ones). Deterministic: the same project gives the same picture. Drag a node to pin it.
 */
public final class RelationsView extends GraphView {
    private record Kind(EdgeType type, String label, boolean on) {}

    private static final List<Kind> KINDS = List.of(
            new Kind(EdgeType.LINKS, "Links", true),
            new Kind(EdgeType.REDIRECTS, "Redirects", true),
            new Kind(EdgeType.WORKFLOW, "Workflow", true),
            new Kind(EdgeType.MANUAL, "Manual", true),
            new Kind(EdgeType.DECLARED, "API spec", false),
            new Kind(EdgeType.SHARED_SCHEMA, "Shared schema (heuristic)", false),
            new Kind(EdgeType.REFERER, "Referer (heuristic)", false),
            new Kind(EdgeType.TEMPORAL, "Temporal (heuristic)", false));

    public RelationsView(UiContext ctx) {
        super(ctx);
        options.maxNodes = 2000;
        options.overlay = EnumSet.noneOf(EdgeType.class);
        toolbar.add(new JLabel("Relations:"));
        for (Kind k : KINDS) {
            JCheckBox c = new JCheckBox(k.label(), k.on());
            c.setToolTipText(k.type().meaning());
            if (k.on()) options.overlay.add(k.type());
            c.addActionListener(e -> {
                if (c.isSelected()) options.overlay.add(k.type());
                else options.overlay.remove(k.type());
                if (options.overlay.isEmpty()) {
                    c.setSelected(true);
                    options.overlay.add(k.type());
                    return;
                }
                rebuild();
            });
            toolbar.add(c);
        }
    }

    @Override public String id() { return "relations"; }
    @Override public String title() { return "Relations graph"; }

    @Override
    protected Scene project(ProjectModel m, EndpointFilter f, Projections.Options o, Projections.TextMeasure tm) {
        return Projections.relations(m, f, o, tm);
    }
}
