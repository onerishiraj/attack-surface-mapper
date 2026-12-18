package io.attacksurfacemapper.ui.views;

import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.graph.Projections;
import io.attacksurfacemapper.layout.Scene;
import io.attacksurfacemapper.model.ChangeKind;
import io.attacksurfacemapper.model.EdgeType;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;
import io.attacksurfacemapper.ui.graph.GraphCanvas;
import io.attacksurfacemapper.ui.graph.GraphView;

import javax.swing.JCheckBox;
import java.util.Set;

/**
 * Directory tree (left-to-right), mind map (radial) and coverage heatmap: the same origin → path hierarchy,
 * folders collapsed with counts once the node budget is reached, optional relationship overlays.
 */
public final class HierarchyView extends GraphView {
    public enum Kind { DIRECTORY, MIND_MAP, COVERAGE }

    private final Kind kind;

    public HierarchyView(UiContext ctx, Kind kind) {
        super(ctx);
        this.kind = kind;
        if (kind == Kind.COVERAGE) {
            options.color = Projections.ColorMode.COVERAGE;
            javax.swing.JLabel legend = Ui.muted("Grey none · amber <50% · olive <100% · green all · red finding  (?)", ctx.theme());
            legend.setToolTipText("<html>Colour = share of active checklist categories with a recorded outcome (pass or finding) for the endpoint,<br>"
                    + "across all roles. Not-applicable categories are excluded. Folders show the average of their endpoints.<br>"
                    + "Coverage reflects what was recorded, not that the application is secure.</html>");
            toolbar.add(legend);
        } else {
            addToolbarLabel("Show relations:");
            overlayToggle("Links", EdgeType.LINKS, kind == Kind.DIRECTORY);
            overlayToggle("Redirects", EdgeType.REDIRECTS, true);
            overlayToggle("Workflow", EdgeType.WORKFLOW, false);
            overlayToggle("Manual", EdgeType.MANUAL, true);
            JCheckBox heuristic = new JCheckBox("Referer (heuristic)", false);
            heuristic.setToolTipText("Referer-based relations are inferred, drawn dashed, and may be wrong");
            heuristic.addActionListener(e -> {
                if (heuristic.isSelected()) options.overlay.add(EdgeType.REFERER);
                else options.overlay.remove(EdgeType.REFERER);
                options.includeHeuristic = heuristic.isSelected();
                rebuild();
            });
            toolbar.add(heuristic);
        }
        toolbar.add(Ui.button("Expand all", "Expand every folder (large maps may become slow to read)", e -> {
            options.collapsed.clear();
            options.autoExpandBudget = Integer.MAX_VALUE;
            rebuild();
        }));
        toolbar.add(Ui.button("Collapse", "Collapse to the top levels", e -> {
            options.expanded.clear();
            options.collapsed.clear();
            options.autoExpandBudget = 60;
            rebuild();
        }));
        toolbar.add(Ui.button("Auto", "Expand automatically up to about 400 visible nodes", e -> {
            options.expanded.clear();
            options.collapsed.clear();
            options.autoExpandBudget = 400;
            rebuild();
        }));
    }

    private void overlayToggle(String label, EdgeType t, boolean on) {
        JCheckBox c = new JCheckBox(label, on);
        if (on) options.overlay.add(t);
        c.addActionListener(e -> {
            if (c.isSelected()) options.overlay.add(t);
            else options.overlay.remove(t);
            rebuild();
        });
        toolbar.add(c);
    }

    @Override
    public String id() {
        return switch (kind) {
            case DIRECTORY -> "directory";
            case MIND_MAP -> "mindmap";
            case COVERAGE -> "coverage";
        };
    }

    @Override
    public String title() {
        return switch (kind) {
            case DIRECTORY -> "Directory";
            case MIND_MAP -> "Mind map";
            case COVERAGE -> "Coverage";
        };
    }

    @Override
    protected GraphCanvas.TreeMode treeMode() {
        return kind == Kind.MIND_MAP ? GraphCanvas.TreeMode.RADIAL : GraphCanvas.TreeMode.HORIZONTAL;
    }

    @Override
    protected boolean affectedBy(Set<ChangeKind> kinds) {
        return super.affectedBy(kinds) || kind == Kind.COVERAGE && kinds.contains(ChangeKind.TESTS);
    }

    @Override
    protected Scene project(ProjectModel m, EndpointFilter f, Projections.Options o, Projections.TextMeasure tm) {
        return Projections.hierarchy(m, f, o, tm, kind == Kind.MIND_MAP).scene();
    }
}
