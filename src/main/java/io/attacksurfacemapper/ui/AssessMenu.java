package io.attacksurfacemapper.ui;

import io.attacksurfacemapper.assessment.Recorder;
import io.attacksurfacemapper.assessment.Role;
import io.attacksurfacemapper.assessment.Snapshots;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.model.Recording;
import io.attacksurfacemapper.model.Snapshot;
import io.attacksurfacemapper.ui.dialogs.GroupsDialog;
import io.attacksurfacemapper.ui.dialogs.RolesDialog;

import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/** "Assess" command menu: acting role, workflow recording, snapshots, groups, roles and checklist. */
public final class AssessMenu {
    private record Choice(String id, String name) {
        @Override public String toString() { return name; }
    }

    private final UiContext ctx;
    private final JComponent owner;
    private final Runnable onSnapshot;
    /** Opens capture settings when they live in the host's settings window (no toolbar button then); else null. */
    private Runnable captureSettings;

    public AssessMenu(UiContext ctx, JComponent owner, Runnable onSnapshot) {
        this.ctx = ctx;
        this.owner = owner;
        this.onSnapshot = onSnapshot;
    }

    public void setCaptureSettings(Runnable open) { this.captureSettings = open; }

    public JButton button() {
        JButton[] b = new JButton[1];
        b[0] = Ui.button("Assess ▾", "Acting role, workflow recording, snapshots, function groups, roles and checklist",
                e -> menu().show(b[0], 0, b[0].getHeight()));
        return b[0];
    }

    public JPopupMenu menu() {
        JPopupMenu p = new JPopupMenu();
        Recording active = ctx.model().read(() -> Recorder.active(ctx.model()));
        p.add(Ui.action("Acting as role…", "Label new live traffic with the role you are testing as", e -> actAs()));
        p.addSeparator();
        if (active == null) {
            p.add(Ui.action("Record workflow…", "Record the order of the requests you make next as a named workflow", e -> startRecording()));
        } else {
            p.add(Ui.action("Stop recording \"" + active.name + "\"", null, e -> stopRecording()));
            p.add(Ui.action(active.state == Recording.State.PAUSED ? "Resume recording" : "Pause recording", null, e -> pauseRecording(active)));
        }
        p.addSeparator();
        p.add(Ui.action("Snapshot current map…", "Freeze the map to compare later (for example before and after a release)", e -> snapshot()));
        p.add(Ui.action("Compare snapshots", null, e -> onSnapshot.run()));
        p.addSeparator();
        p.add(Ui.action("Function groups and rules…", null, e -> new GroupsDialog(SwingUtilities.getWindowAncestor(owner), ctx).setVisible(true)));
        p.add(Ui.action("Roles and checklist…", null, e -> new RolesDialog(SwingUtilities.getWindowAncestor(owner), ctx).setVisible(true)));
        if (captureSettings != null) {
            p.add(Ui.action("Capture settings…", "Tools, scope and exclusions, in " + ctx.host.captureSettingsLocation(), e -> captureSettings.run()));
        }
        p.addSeparator();
        String sel = ctx.selection.primary();
        boolean isEndpoint = sel != null && ctx.model().read(() -> ctx.model().endpoint(sel)) != null;
        String aiWhy = io.attacksurfacemapper.ai.AiService.unavailable(ctx);
        if (isEndpoint && aiWhy == null) {
            javax.swing.JMenu ai = AiMenu.analyze(ctx, owner, sel);
            ai.setText("Analyze selected endpoint with AI");
            p.add(ai);
        } else {
            javax.swing.JMenuItem ai = new javax.swing.JMenuItem("Analyze selected endpoint with AI");
            ai.setEnabled(false);
            ai.setToolTipText(aiWhy != null ? aiWhy : "Select an endpoint first");
            p.add(ai);
        }
        p.add(Ui.action("AI prompt library…", "Edit the saved prompts used by Analyze with AI", e -> AiMenu.library(ctx, owner)));
        if (io.attacksurfacemapper.ai.ExternalProviders.configurable()) {
            p.add(Ui.action("AI settings…", io.attacksurfacemapper.ai.ExternalProviders.settingsTooltip(), e -> AiMenu.settings(ctx, owner)));
        }
        return p;
    }

    private JComboBox<Choice> roleCombo(String selected, String noneLabel) {
        ProjectModel m = ctx.model();
        JComboBox<Choice> c = new JComboBox<>();
        c.addItem(new Choice(null, noneLabel));
        for (Role r : m.read(() -> List.copyOf(m.roles()))) {
            c.addItem(new Choice(r.id(), r.name()));
            if (r.id().equals(selected)) c.setSelectedIndex(c.getItemCount() - 1);
        }
        return c;
    }

    void actAs() {
        JComboBox<Choice> roles = roleCombo(ctx.actingRole(), "Not role-specific");
        JTextField label = new JTextField(ctx.actingLabel() == null ? "" : ctx.actingLabel(), 24);
        JPanel p = form(new String[]{"Role", "Session label (optional)"}, roles, label);
        p.add(Ui.muted("<html>Applies to traffic captured from now on. " + io.attacksurfacemapper.Product.NAME + " does not read cookies to guess roles.<br>"
                + "Make sure the browser really is logged in as this role.</html>", ctx.theme()), gbc(0, 2, 2));
        if (JOptionPane.showConfirmDialog(owner, p, "Acting as role", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE)
                != JOptionPane.OK_OPTION) return;
        String role = ((Choice) roles.getSelectedItem()).id();
        String l = label.getText().strip();
        ctx.actAs(role, l.isEmpty() ? null : l);
    }

    void startRecording() {
        ProjectModel m = ctx.model();
        JTextField name = new JTextField("Workflow " + (m.read(() -> m.recordings().size()) + 1), 24);
        JComboBox<Choice> roles = roleCombo(ctx.actingRole(), "Not role-specific");
        List<String> origins = m.read(() -> {
            Set<String> s = new TreeSet<>();
            for (Endpoint e : m.endpoints()) s.add(e.origin().key());
            return new ArrayList<>(s);
        });
        JList<String> originList = new JList<>(origins.toArray(String[]::new));
        originList.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        originList.setVisibleRowCount(Math.min(6, Math.max(2, origins.size())));
        String sel = ctx.selection.primary();
        Endpoint se = sel == null ? null : m.read(() -> m.endpoint(sel));
        if (se != null) originList.setSelectedValue(se.origin().key(), true);
        JPanel p = form(new String[]{"Name", "Role", "Origins (none selected = all in scope)"}, name, roles, new JScrollPane(originList));
        p.add(Ui.muted("<html>Only live traffic captured while recording becomes workflow steps, in arrival order.<br>"
                + "Requests closer than 300 ms are marked as possibly parallel.</html>", ctx.theme()), gbc(0, 3, 2));
        if (JOptionPane.showConfirmDialog(owner, p, "Record workflow", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE)
                != JOptionPane.OK_OPTION) return;
        String role = ((Choice) roles.getSelectedItem()).id();
        Set<String> o = new LinkedHashSet<>(originList.getSelectedValuesList());
        m.write(() -> Recorder.start(m, name.getText(), role, ctx.actingLabel(), o));
        if (ctx.app.captureSettings().paused()) {
            JOptionPane.showMessageDialog(owner, "Live capture is paused. Resume capture so the workflow steps are recorded.");
        }
        ctx.refresher.flushNow();
    }

    void stopRecording() {
        ProjectModel m = ctx.model();
        m.write(() -> Recorder.stopAll(m));
        ctx.refresher.flushNow();
    }

    private void pauseRecording(Recording r) {
        ProjectModel m = ctx.model();
        m.write(() -> Recorder.pause(m, r.id, r.state != Recording.State.PAUSED));
        ctx.refresher.flushNow();
    }

    void snapshot() {
        ProjectModel m = ctx.model();
        JTextField name = new JTextField("Snapshot " + Ui.time(System.currentTimeMillis()), 26);
        JTextField env = new JTextField(24);
        JPanel p = form(new String[]{"Name", "Environment (optional)"}, name, env);
        if (JOptionPane.showConfirmDialog(owner, p, "Snapshot current map", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE)
                != JOptionPane.OK_OPTION) return;
        String fp = ctx.app.normalizationSettings().fingerprint();
        String scope = ctx.app.captureSettings().scopeMode() == io.attacksurfacemapper.capture.CaptureSettings.ScopeMode.BURP_SCOPE
                ? "Burp target scope" : "domains: " + String.join(", ", ctx.app.captureSettings().domains());
        Snapshot s = m.read(() -> Snapshots.capture(m, name.getText().isBlank() ? "Snapshot" : name.getText().strip(),
                env.getText().strip(), scope, fp));
        m.write(() -> m.putSnapshot(s));
        ctx.refresher.flushNow();
    }

    /** One-line status for the status bar, or null when nothing is active. */
    public static String status(UiContext ctx) {
        StringBuilder b = new StringBuilder();
        String role = ctx.actingRole();
        if (role != null) {
            Role r = ctx.model().read(() -> ctx.model().role(role));
            b.append("Acting as ").append(r == null ? role : r.name());
            if (ctx.actingLabel() != null) b.append(" (").append(ctx.actingLabel()).append(')');
        }
        Recording rec = ctx.model().read(() -> Recorder.active(ctx.model()));
        if (rec != null) {
            if (b.length() > 0) b.append("  ·  ");
            b.append(rec.state == Recording.State.PAUSED ? "⏸ Paused \"" : "● Recording \"").append(rec.name).append("\" — ")
                    .append(rec.steps.size()).append(" steps");
        }
        return b.length() == 0 ? null : b.toString();
    }

    private static JPanel form(String[] labels, JComponent... fields) {
        JPanel p = new JPanel(new GridBagLayout());
        for (int i = 0; i < labels.length; i++) {
            GridBagConstraints g = gbc(0, i, 1);
            g.weightx = 0;
            p.add(new JLabel(labels[i]), g);
            p.add(fields[i], gbc(1, i, 1));
        }
        return p;
    }

    private static GridBagConstraints gbc(int x, int y, int w) {
        GridBagConstraints g = new GridBagConstraints();
        g.gridx = x;
        g.gridy = y;
        g.gridwidth = w;
        g.weightx = 1;
        g.fill = GridBagConstraints.HORIZONTAL;
        g.anchor = GridBagConstraints.WEST;
        g.insets = new Insets(4, 4, 4, 4);
        return g;
    }
}
