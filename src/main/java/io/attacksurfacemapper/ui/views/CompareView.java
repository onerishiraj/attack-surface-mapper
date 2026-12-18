package io.attacksurfacemapper.ui.views;

import io.attacksurfacemapper.assessment.Snapshots;
import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.graph.Projections;
import io.attacksurfacemapper.layout.Scene;
import io.attacksurfacemapper.model.ChangeKind;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.model.Snapshot;
import io.attacksurfacemapper.ui.Theme;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;
import io.attacksurfacemapper.ui.graph.GraphCanvas;
import io.attacksurfacemapper.ui.graph.GraphView;

import javax.swing.DefaultComboBoxModel;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/** Snapshot comparison: baseline snapshot against another snapshot or the current map. */
public final class CompareView extends GraphView {
    private record Choice(String id, String label) {
        @Override public String toString() { return label; }
    }

    static final String CURRENT = "__current__";
    private final JComboBox<Choice> base = new JComboBox<>();
    private final JComboBox<Choice> target = new JComboBox<>();
    private final JCheckBox hideUnchanged = new JCheckBox("Only differences", true);
    private final JLabel summary = Ui.plain(" ");
    private boolean updating;
    private volatile String baseId;
    private volatile String targetId = CURRENT;

    public CompareView(UiContext ctx) {
        super(ctx);
        toolbar.add(new JLabel("Baseline"));
        toolbar.add(base);
        toolbar.add(new JLabel("compared with"));
        toolbar.add(target);
        toolbar.add(hideUnchanged);
        toolbar.add(summary);
        base.getAccessibleContext().setAccessibleName("Baseline snapshot");
        target.getAccessibleContext().setAccessibleName("Comparison target");
        base.addActionListener(e -> { if (!updating) { baseId = id(base); rebuild(); } });
        target.addActionListener(e -> { if (!updating) { targetId = id(target); rebuild(); } });
        summary.getAccessibleContext().setAccessibleName("Comparison summary");
        hideUnchanged.addActionListener(e -> rebuild());
        reloadChoices();
    }

    private static String id(JComboBox<Choice> c) {
        Choice x = (Choice) c.getSelectedItem();
        return x == null ? null : x.id();
    }

    private void reloadChoices() {
        ProjectModel m = ctx.model();
        List<Snapshot> snaps = m.read(() -> m.snapshots().stream().sorted(Comparator.comparingLong(Snapshot::created)).toList());
        DefaultComboBoxModel<Choice> b = new DefaultComboBoxModel<>(), t = new DefaultComboBoxModel<>();
        t.addElement(new Choice(CURRENT, "Current map"));
        for (Snapshot s : snaps) {
            Choice c = new Choice(s.id(), s.name() + " (" + Ui.time(s.created()) + ", " + s.endpoints().size() + " endpoints)");
            b.addElement(c);
            t.addElement(c);
        }
        updating = true;
        base.setModel(b);
        target.setModel(t);
        if (baseId == null && !snaps.isEmpty()) baseId = snaps.get(snaps.size() - 1).id();
        select(base, baseId);
        select(target, targetId);
        updating = false;
    }

    private static void select(JComboBox<Choice> c, String id) {
        for (int i = 0; i < c.getItemCount(); i++) if (Objects.equals(c.getItemAt(i).id(), id)) c.setSelectedIndex(i);
    }

    @Override public String id() { return "compare"; }
    @Override public String title() { return "Compare"; }
    @Override protected GraphCanvas.TreeMode treeMode() { return GraphCanvas.TreeMode.HORIZONTAL; }

    @Override
    public void refresh(Set<ChangeKind> kinds) {
        if (kinds.contains(ChangeKind.SNAPSHOTS) || kinds.contains(ChangeKind.PROJECT)) reloadChoices();
        super.refresh(kinds);
    }

    @Override
    public void setFilter(io.attacksurfacemapper.graph.EndpointFilter f) {
        reloadChoices(); // called when the view is shown; snapshot list may have changed while hidden
        super.setFilter(f);
    }

    @Override
    protected boolean affectedBy(Set<ChangeKind> kinds) {
        return kinds.contains(ChangeKind.SNAPSHOTS) || CURRENT.equals(targetId) && kinds.contains(ChangeKind.ENDPOINTS);
    }

    private volatile Snapshots.Diff lastDiff;

    @Override
    protected Scene project(ProjectModel m, EndpointFilter f, Projections.Options o, Projections.TextMeasure tm) {
        Snapshot b = baseId == null ? null : m.snapshot(baseId);
        if (b == null) {
            Scene s = new Scene();
            s.emptyMessage = "No snapshots yet. Use \"Snapshot…\" to freeze the current map, then compare later or after a release.";
            lastDiff = null;
            return s;
        }
        Snapshot t = CURRENT.equals(targetId) || targetId == null ? Snapshots.capture(m, "Current map", null, null, b.normalizationFingerprint())
                : m.snapshot(targetId);
        if (t == null) t = Snapshots.capture(m, "Current map", null, null, b.normalizationFingerprint());
        Snapshots.Diff d = Snapshots.diff(b, t);
        lastDiff = d;
        Set<String> live = new HashSet<>();
        m.endpoints().forEach(e -> live.add(e.id()));
        return Projections.compare(d, live, tm, hideUnchanged.isSelected());
    }

    @Override
    protected void afterScene(Scene s) {
        Snapshots.Diff d = lastDiff;
        if (d == null) {
            summary.setText(" ");
            return;
        }
        summary.setText("+" + d.count(Snapshots.Change.ADDED) + " added · −" + d.count(Snapshots.Change.REMOVED) + " removed · ~"
                + d.count(Snapshots.Change.CHANGED) + " changed · " + d.count(Snapshots.Change.UNCHANGED) + " unchanged"
                + (d.normalizationDiffers() ? "   ⚠ normalization rules differ: some changes may only be different grouping" : ""));
        summary.setForeground(d.normalizationDiffers() ? Theme.hex(0xD9A400) : ctx.theme().ink);
    }
}
