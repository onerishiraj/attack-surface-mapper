package io.attacksurfacemapper.ui.panels;

import io.attacksurfacemapper.graph.GroupClassifier;
import io.attacksurfacemapper.model.FunctionGroup;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;

import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import java.awt.FlowLayout;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/** Functional-group membership of one endpoint: confirm or reject rule suggestions, add or remove manually. */
public final class MembershipPanel extends JPanel {
    private final UiContext ctx;
    private String endpointId;

    public MembershipPanel(UiContext ctx) {
        this.ctx = ctx;
        setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
        setAlignmentX(LEFT_ALIGNMENT);
    }

    public void show(String endpointId) {
        this.endpointId = endpointId;
        rebuild();
    }

    public void rebuild() {
        removeAll();
        if (endpointId != null) {
            ProjectModel m = ctx.model();
            List<FunctionGroup> groups = m.read(() -> m.groups().stream().map(FunctionGroup::copy)
                    .sorted(Comparator.comparingInt((FunctionGroup g) -> g.order)).toList());
            for (FunctionGroup g : groups) {
                FunctionGroup.Member mem = g.members.get(endpointId);
                JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
                row.setAlignmentX(LEFT_ALIGNMENT);
                String state = mem == null ? "not a member" : mem.status().name().toLowerCase(Locale.ROOT)
                        + (mem.status() == FunctionGroup.MemberStatus.SUGGESTED ? " (" + mem.reason() + ")" : "");
                JLabel l = Ui.plain(g.name + " — " + state);
                if (mem == null || mem.status() == FunctionGroup.MemberStatus.REJECTED) l.setForeground(ctx.theme().muted);
                row.add(l);
                if (mem == null || mem.status() != FunctionGroup.MemberStatus.CONFIRMED)
                    row.add(small(mem == null ? "Add" : "Confirm", () -> decide(g.id, FunctionGroup.MemberStatus.CONFIRMED)));
                if (mem != null && mem.status() != FunctionGroup.MemberStatus.REJECTED)
                    row.add(small(mem.status() == FunctionGroup.MemberStatus.CONFIRMED ? "Remove" : "Reject",
                            () -> decide(g.id, FunctionGroup.MemberStatus.REJECTED)));
                add(row);
            }
        }
        revalidate();
        repaint();
    }

    private JButton small(String label, Runnable r) {
        JButton b = Ui.button(label, null, e -> r.run());
        b.putClientProperty("JButton.buttonType", "roundRect");
        b.setFont(ctx.theme().small);
        return b;
    }

    private void decide(String groupId, FunctionGroup.MemberStatus status) {
        ProjectModel m = ctx.model();
        String ep = endpointId;
        FunctionGroup before = m.read(() -> m.group(groupId).copy());
        m.write(() -> GroupClassifier.decide(m, groupId, ep, status, "manual"));
        FunctionGroup after = m.read(() -> m.group(groupId).copy());
        ctx.undo.push("Change function membership", () -> m.write(() -> m.putGroup(before.copy())), () -> m.write(() -> m.putGroup(after.copy())));
        ctx.refresher.flushNow();
        rebuild();
    }
}
