package io.surfaceatlas.ui.views;

import io.surfaceatlas.graph.EndpointFilter;
import io.surfaceatlas.graph.Projections;
import io.surfaceatlas.layout.Scene;
import io.surfaceatlas.model.ChangeKind;
import io.surfaceatlas.model.ProjectModel;
import io.surfaceatlas.ui.UiContext;
import io.surfaceatlas.ui.graph.GraphView;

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
