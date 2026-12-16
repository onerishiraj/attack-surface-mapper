package io.surfaceatlas.ui.dialogs;

import io.surfaceatlas.capture.CaptureSettings;
import io.surfaceatlas.domain.ToolKind;
import io.surfaceatlas.ui.Ui;
import io.surfaceatlas.ui.UiContext;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.ButtonGroup;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JRadioButton;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTextArea;
import javax.swing.SpinnerNumberModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Window;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Capture sources, scope and resource policy for the open project. */
public final class CaptureSettingsDialog extends JDialog {
    private boolean saved;

    public CaptureSettingsDialog(Window owner, UiContext ctx) {
        super(io.surfaceatlas.ui.Ui.owner(owner, ctx), "Capture settings", ModalityType.APPLICATION_MODAL);
        CaptureSettings s = ctx.app.captureSettings();
        JPanel body = new JPanel();
        body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));
        Ui.pad(body, 10, 12);

        JLabel intro = new JLabel("<html>" + io.surfaceatlas.Product.NAME + " only observes traffic: requests are never modified, intercepted, replayed or sent. "
                + "Capture only systems you are authorised to test.</html>");
        intro.setAlignmentX(LEFT_ALIGNMENT);
        body.add(intro);

        JPanel tools = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        tools.setBorder(BorderFactory.createTitledBorder("Capture from Burp tools"));
        Map<ToolKind, JCheckBox> toolBoxes = new EnumMap<>(ToolKind.class);
        for (ToolKind t : List.of(ToolKind.PROXY, ToolKind.REPEATER, ToolKind.INTRUDER, ToolKind.SCANNER, ToolKind.TARGET,
                ToolKind.EXTENSIONS, ToolKind.SEQUENCER, ToolKind.RECORDED_LOGIN)) {
            JCheckBox c = new JCheckBox(t.label(), s.tools().contains(t));
            if (t == ToolKind.INTRUDER || t == ToolKind.SCANNER) c.setToolTipText("High volume: may add many observations");
            toolBoxes.put(t, c);
            tools.add(c);
        }
        tools.setAlignmentX(LEFT_ALIGNMENT);
        body.add(tools);

        JPanel scope = new JPanel(new BorderLayout(4, 4));
        scope.setBorder(BorderFactory.createTitledBorder("Scope"));
        JRadioButton burp = new JRadioButton("Use Burp's target scope (recommended)", s.scopeMode() == CaptureSettings.ScopeMode.BURP_SCOPE);
        JRadioButton domains = new JRadioButton("Only these hosts / origins:", s.scopeMode() == CaptureSettings.ScopeMode.DOMAINS);
        ButtonGroup g = new ButtonGroup();
        g.add(burp);
        g.add(domains);
        JTextArea domainText = new JTextArea(String.join("\n", s.domains()), 4, 40);
        domainText.setToolTipText("One per line: example.com, *.example.com, https://api.example.com:8443");
        JTextArea exclText = new JTextArea(String.join("\n", s.exclusions()), 4, 40);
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
        JComboBox<CaptureSettings.ResourcePolicy> policy = new JComboBox<>(CaptureSettings.ResourcePolicy.values());
        policy.setRenderer((list, v, i, sel, f) -> new JLabel(v == null ? "" : v.label()));
        policy.setSelectedItem(s.resourcePolicy());
        JSpinner maxBody = new JSpinner(new SpinnerNumberModel(s.maxBodyBytes() / 1024, 0, 16 * 1024, 64));
        res.add(policy);
        res.add(new JLabel("Max stored body (KB)"));
        res.add(maxBody);
        res.setAlignmentX(LEFT_ALIGNMENT);
        body.add(res);

        add(body, BorderLayout.CENTER);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        buttons.add(Ui.button("Cancel", null, e -> dispose()));
        var ok = Ui.button("Save", null, e -> {
            Set<ToolKind> sel = EnumSet.noneOf(ToolKind.class);
            toolBoxes.forEach((t, c) -> { if (c.isSelected()) sel.add(t); });
            CaptureSettings n = s.withTools(sel)
                    .withScope(burp.isSelected() ? CaptureSettings.ScopeMode.BURP_SCOPE : CaptureSettings.ScopeMode.DOMAINS,
                            lines(domainText.getText()), lines(exclText.getText()))
                    .withResources((CaptureSettings.ResourcePolicy) policy.getSelectedItem(), ((Integer) maxBody.getValue()) * 1024);
            ctx.app.setCaptureSettings(n);
            saved = true;
            dispose();
        });
        buttons.add(ok);
        getRootPane().setDefaultButton(ok);
        Ui.bindKey(getRootPane(), "ESCAPE", "close", this::dispose);
        add(buttons, BorderLayout.SOUTH);
        pack();
        setLocationRelativeTo(owner);
    }

    public boolean saved() { return saved; }

    static List<String> lines(String s) {
        return Arrays.stream(s.split("\\R")).map(String::strip).filter(x -> !x.isEmpty() && x.length() < 300).limit(500).toList();
    }
}
