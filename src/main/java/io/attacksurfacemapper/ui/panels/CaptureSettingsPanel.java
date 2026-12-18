package io.attacksurfacemapper.ui.panels;

import io.attacksurfacemapper.capture.CaptureSettings;
import io.attacksurfacemapper.domain.ToolKind;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.ButtonGroup;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JRadioButton;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTextArea;
import javax.swing.SpinnerNumberModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.event.HierarchyEvent;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Capture sources, scope and resource policy for the open project. Inside Burp this panel lives in Burp's Settings
 * window (registered through the Montoya settings-panel API) with its own Apply / Revert buttons; standalone it is
 * wrapped in a dialog. It reloads the open project's settings whenever it is shown (unless it holds unapplied edits)
 * and whenever the project changes.
 */
public final class CaptureSettingsPanel extends JPanel {
    /** Words Burp's settings search matches this panel by. */
    public static final Set<String> KEYWORDS = Set.of(io.attacksurfacemapper.Product.NAME, "capture", "scope", "exclusions", "attack surface",
            "endpoint map", "static assets", "body size");

    private final UiContext ctx;
    private final Map<ToolKind, JCheckBox> toolBoxes = new EnumMap<>(ToolKind.class);
    private final JRadioButton burp = new JRadioButton("Use Burp's target scope (recommended)");
    private final JRadioButton domains = new JRadioButton("Only these hosts / origins:");
    private final JTextArea domainText = new JTextArea(4, 40);
    private final JTextArea exclText = new JTextArea(4, 40);
    private final JComboBox<CaptureSettings.ResourcePolicy> policy = new JComboBox<>(CaptureSettings.ResourcePolicy.values());
    private final JSpinner maxBody = new JSpinner(new SpinnerNumberModel(0, 0, 16 * 1024, 64));
    private final JLabel status = new JLabel(" ");
    private final JLabel project = new JLabel(" ");
    /** What the controls showed right after the last load; edits are "unapplied" when they differ from it. */
    private CaptureSettings baseline;

    /** @param ownButtons true inside Burp's Settings window (Apply / Revert); false when a dialog supplies Save / Cancel */
    public CaptureSettingsPanel(UiContext ctx, boolean ownButtons) {
        super(new BorderLayout());
        this.ctx = ctx;
        JPanel body = new JPanel();
        body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));
        Ui.pad(body, 10, 12);

        JLabel intro = new JLabel("<html>" + Ui.html(io.attacksurfacemapper.Product.NAME) + " only observes traffic: requests are never modified, intercepted, "
                + "replayed or sent. Capture only systems you are authorised to test.</html>");
        intro.setAlignmentX(LEFT_ALIGNMENT);
        body.add(intro);
        project.setAlignmentX(LEFT_ALIGNMENT);
        body.add(project);

        JPanel tools = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        tools.setBorder(BorderFactory.createTitledBorder("Capture from Burp tools"));
        for (ToolKind t : List.of(ToolKind.PROXY, ToolKind.REPEATER, ToolKind.INTRUDER, ToolKind.SCANNER, ToolKind.TARGET,
                ToolKind.EXTENSIONS, ToolKind.SEQUENCER, ToolKind.RECORDED_LOGIN)) {
            JCheckBox c = new JCheckBox(t.label());
            if (t == ToolKind.INTRUDER || t == ToolKind.SCANNER) c.setToolTipText("High volume: may add many observations");
            toolBoxes.put(t, c);
            tools.add(c);
        }
        tools.setAlignmentX(LEFT_ALIGNMENT);
        body.add(tools);

        JPanel scope = new JPanel(new BorderLayout(4, 4));
        scope.setBorder(BorderFactory.createTitledBorder("Scope"));
        ButtonGroup g = new ButtonGroup();
        g.add(burp);
        g.add(domains);
        domainText.setToolTipText("One per line: example.com, *.example.com, https://api.example.com:8443");
        exclText.setToolTipText("One per line: /logout (path prefix), *.png (extension), telemetry.example.com (host). Exclusions always win.");
        JPanel radios = new JPanel();
        radios.setLayout(new BoxLayout(radios, BoxLayout.Y_AXIS));
        radios.add(burp);
        radios.add(new JLabel("   With Burp scope empty, nothing is captured."));
        radios.add(domains);
        scope.add(radios, BorderLayout.NORTH);
        JPanel lists = new JPanel(new java.awt.GridLayout(1, 2, 8, 0));
        JPanel d = new JPanel(new BorderLayout());
        d.add(new JLabel("Hosts / origins"), BorderLayout.NORTH);
        d.add(new JScrollPane(domainText), BorderLayout.CENTER);
        JPanel x = new JPanel(new BorderLayout());
        x.add(new JLabel("Exclusions (apply in both modes)"), BorderLayout.NORTH);
        x.add(new JScrollPane(exclText), BorderLayout.CENTER);
        lists.add(d);
        lists.add(x);
        scope.add(lists, BorderLayout.CENTER);
        scope.setAlignmentX(LEFT_ALIGNMENT);
        body.add(scope);

        JPanel res = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        res.setBorder(BorderFactory.createTitledBorder("Resources and storage"));
        policy.setRenderer((list, v, i, sel, f) -> new JLabel(v == null ? "" : v.label()));
        res.add(policy);
        res.add(new JLabel("Max stored body (KB)"));
        res.add(maxBody);
        res.setAlignmentX(LEFT_ALIGNMENT);
        body.add(res);

        if (ownButtons) {
            JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
            JButton apply = Ui.button("Apply", "Save these capture settings for the open project", e -> apply());
            JButton revert = Ui.button("Revert", "Discard unapplied changes", e -> reload());
            buttons.add(apply);
            buttons.add(revert);
            buttons.add(status);
            buttons.setAlignmentX(LEFT_ALIGNMENT);
            body.add(buttons);
        }
        add(body, BorderLayout.NORTH);
        reload();
        // Burp keeps the panel between visits to its Settings window: pick up changes made since, unless edits are pending.
        addHierarchyListener(e -> {
            if ((e.getChangeFlags() & HierarchyEvent.SHOWING_CHANGED) != 0 && isShowing() && !dirty()) reload();
        });
    }

    /** Shows the open project's current settings, discarding unapplied edits. */
    public void reload() {
        CaptureSettings s = ctx.app.captureSettings();
        toolBoxes.forEach((t, c) -> c.setSelected(s.tools().contains(t)));
        burp.setSelected(s.scopeMode() == CaptureSettings.ScopeMode.BURP_SCOPE);
        domains.setSelected(s.scopeMode() == CaptureSettings.ScopeMode.DOMAINS);
        domainText.setText(String.join("\n", s.domains()));
        exclText.setText(String.join("\n", s.exclusions()));
        policy.setSelectedItem(s.resourcePolicy());
        maxBody.setValue(s.maxBodyBytes() / 1024);
        project.setText("Settings for the open project: " + (ctx.app.current() == null ? "none" : ctx.app.current().name()));
        status.setText(" ");
        baseline = build(s);
    }

    /** Saves the edits into the open project. Pause state and fields this panel does not show are kept as they are now. */
    public void apply() {
        ctx.app.setCaptureSettings(build(ctx.app.captureSettings()));
        reload();
        status.setText("Applied.");
        ctx.refresher.flushNow();
    }

    /** True when the controls hold edits that are not applied yet. */
    public boolean dirty() {
        return baseline != null && !build(baseline).equals(baseline);
    }

    CaptureSettings build(CaptureSettings base) {
        Set<ToolKind> sel = EnumSet.noneOf(ToolKind.class);
        toolBoxes.forEach((t, c) -> { if (c.isSelected()) sel.add(t); });
        return base.withTools(sel)
                .withScope(burp.isSelected() ? CaptureSettings.ScopeMode.BURP_SCOPE : CaptureSettings.ScopeMode.DOMAINS,
                        lines(domainText.getText()), lines(exclText.getText()))
                .withResources((CaptureSettings.ResourcePolicy) policy.getSelectedItem(), ((Integer) maxBody.getValue()) * 1024);
    }

    // test access
    public Map<ToolKind, JCheckBox> toolBoxes() { return toolBoxes; }
    public JTextArea domainText() { return domainText; }
    public JRadioButton domainsMode() { return domains; }
    public String status() { return status.getText(); }

    public static List<String> lines(String s) {
        return Arrays.stream(s.split("\\R")).map(String::strip).filter(x -> !x.isEmpty() && x.length() < 300).limit(500).toList();
    }
}
