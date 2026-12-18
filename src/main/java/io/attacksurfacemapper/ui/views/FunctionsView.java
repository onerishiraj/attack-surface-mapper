package io.attacksurfacemapper.ui.views;

import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.graph.Projections;
import io.attacksurfacemapper.layout.Scene;
import io.attacksurfacemapper.model.ChangeKind;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.ui.UiContext;
import io.attacksurfacemapper.ui.graph.GraphView;

import java.util.Set;

/** Endpoints grouped by business function. Dashed outline = rule suggestion awaiting confirmation. */
public final class FunctionsView extends GraphView {
    public FunctionsView(UiContext ctx) {
        super(ctx);
        addToolbarLabel("Groups come from editable rules; dashed members are suggestions. An endpoint can appear in several groups.");
    }

    @Override public String id() { return "functions"; }
    @Override public String title() { return "Functions"; }

    @Override
    protected boolean affectedBy(Set<ChangeKind> kinds) {
        return super.affectedBy(kinds) || kinds.contains(ChangeKind.GROUPS);
    }

    @Override
    protected Scene project(ProjectModel m, EndpointFilter f, Projections.Options o, Projections.TextMeasure tm) {
        return Projections.functions(m, f, o, tm);
    }
}
