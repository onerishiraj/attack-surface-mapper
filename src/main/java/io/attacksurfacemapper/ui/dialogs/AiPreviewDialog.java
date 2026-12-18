package io.attacksurfacemapper.ui.dialogs;

import io.attacksurfacemapper.ai.AiProvider;
import io.attacksurfacemapper.ai.AiService;
import io.attacksurfacemapper.ai.PromptBuilder;
import io.attacksurfacemapper.ai.PromptLibrary;
import io.attacksurfacemapper.ai.PromptTemplate;
import io.attacksurfacemapper.assessment.AiAnalysis;
import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.project.ProjectStore;
import io.attacksurfacemapper.security.Scenario;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;

import javax.swing.BorderFactory;
import javax.swing.DefaultListCellRenderer;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Window;
import java.util.List;
import java.util.function.Consumer;

/**
 * Shows exactly what will be sent to the model before anything leaves Burp. Redaction is on by default and turning it
 * off needs confirmation. Nothing is sent until Send is pressed.
 */
public final class AiPreviewDialog extends JDialog {
    private final UiContext ctx;
    private final Endpoint endpoint;
    private final Scenario scenario;
    private final Consumer<AiAnalysis> onResult;
    final JComboBox<PromptTemplate> template = new JComboBox<>();
    final JComboBox<AiProvider> provider = new JComboBox<>();
    final JCheckBox redact = new JCheckBox("Redact secrets (cookies, tokens, passwords, keys)", true);
    final JTextArea preview = new JTextArea(24, 96);
    final JLabel status = new JLabel(" ");
    final JButton send;
    private HttpRecord record;
    private boolean recordLoaded;
    PromptBuilder.Built built;

    public AiPreviewDialog(Window owner, UiContext ctx, Endpoint endpoint, PromptTemplate initial, Scenario scenario, Consumer<AiAnalysis> onResult) {
        super(io.attacksurfacemapper.ui.Ui.owner(owner, ctx), "Analyze with AI: " + endpoint.method() + " " + endpoint.displayPath(), ModalityType.MODELESS);
        this.ctx = ctx;
        this.endpoint = endpoint;
        this.scenario = scenario;
        this.onResult = onResult == null ? a -> { } : onResult;
        List<PromptTemplate> ts = PromptLibrary.load(ctx.app.prefs());
        ts.forEach(template::addItem);
        if (initial != null) {
            for (PromptTemplate t : ts) if (t.id().equals(initial.id())) template.setSelectedItem(t);
        }
        List<AiProvider> ps = AiService.providers(ctx);
        ps.forEach(provider::addItem);
        AiProvider pref = AiService.preferred(ps, ctx.app.prefs());
        if (pref != null) provider.setSelectedItem(pref);
        provider.setRenderer(new DefaultListCellRenderer() {
            @Override
            public Component getListCellRendererComponent(JList<?> l, Object v, int i, boolean s, boolean f) {
                AiProvider p = (AiProvider) v;
                String why = p == null ? null : p.unavailableReason();
                String text = p == null ? "No AI provider" : p.label() + (p.local() ? "  (local)" : "") + (why == null ? "" : "  — " + why);
                return super.getListCellRendererComponent(l, text, i, s, f);
            }
        });
        template.getAccessibleContext().setAccessibleName("Prompt template");
        provider.getAccessibleContext().setAccessibleName("AI provider");
        preview.setEditable(false);
        preview.setLineWrap(true);
        preview.setWrapStyleWord(false);
        preview.setFont(ctx.theme().mono);
        preview.getAccessibleContext().setAccessibleName("Exact text that will be sent");

        JPanel top = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        top.add(Ui.plain("Prompt"));
        top.add(template);
        top.add(Ui.plain("Send to"));
        top.add(provider);
        top.add(redact);
        add(top, BorderLayout.NORTH);
        JPanel mid = new JPanel(new BorderLayout(4, 4));
        mid.setBorder(BorderFactory.createEmptyBorder(0, 8, 0, 8));
        mid.add(Ui.muted("Exactly this will be sent. Captured content is marked as untrusted data for the model.", ctx.theme()), BorderLayout.NORTH);
        JScrollPane sp = new JScrollPane(preview);
        sp.setPreferredSize(new Dimension(900, 460));
        mid.add(sp, BorderLayout.CENTER);
        add(mid, BorderLayout.CENTER);
        JPanel bottom = new JPanel(new BorderLayout());
        bottom.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8));
        bottom.add(status, BorderLayout.CENTER);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        send = Ui.button("Send", "Send the text above to the selected provider", e -> send());
        send.setEnabled(false);
        buttons.add(send);
        buttons.add(Ui.button("Cancel", null, e -> dispose()));
        bottom.add(buttons, BorderLayout.EAST);
        add(bottom, BorderLayout.SOUTH);

        template.addActionListener(e -> rebuild());
        provider.addActionListener(e -> updateState());
        redact.addActionListener(e -> {
            if (!redact.isSelected() && JOptionPane.showConfirmDialog(this, "<html>Send secrets such as cookies, tokens and passwords to the "
                    + "model?<br>Only do this when the provider is allowed to see them (for example a local model).</html>",
                    "Turn off redaction", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.YES_OPTION) {
                redact.setSelected(true);
                return;
            }
            rebuild();
        });
        Ui.bindKey(getRootPane(), "ESCAPE", "close", this::dispose);
        pack();
        setLocationRelativeTo(owner);
        loadRecord();
    }

    private void loadRecord() {
        status.setText("Loading the latest exchange…");
        ProjectStore store = ctx.app.store();
        if (store == null) {
            recordLoaded = true;
            rebuild();
            return;
        }
        ctx.background(this, "Loading the latest exchange", () -> {
            List<ProjectStore.RecordRow> rows = store.records(endpoint.id(), 5);
            for (ProjectStore.RecordRow r : rows) if (r.hasResponse()) return store.loadRecord(r.id());
            return rows.isEmpty() ? null : store.loadRecord(rows.get(0).id());
        }, r -> {
            record = r;
            recordLoaded = true;
            rebuild();
        });
    }

    void rebuild() {
        if (!recordLoaded) return;
        PromptTemplate t = (PromptTemplate) template.getSelectedItem();
        if (t == null) return;
        ProjectModel m = ctx.model();
        built = m.read(() -> PromptBuilder.build(m, endpoint, record, t, scenario, redact.isSelected()));
        preview.setText(built.preview());
        preview.setCaretPosition(0);
        updateState();
    }

    private void updateState() {
        AiProvider p = (AiProvider) provider.getSelectedItem();
        String refusal = AiService.refusal(ctx, endpoint);
        String why = refusal != null ? refusal : p == null ? "No AI provider is available" : p.unavailableReason();
        send.setEnabled(built != null && why == null);
        String size = built == null ? "" : String.format(java.util.Locale.ROOT, "%,d characters (about %,d tokens)%s%s", built.chars(),
                built.chars() / 4, built.truncated() ? " · bodies truncated to " + PromptBuilder.MAX_BODY_CHARS / 1024 + " KB" : "",
                built.redacted() ? " · redacted" : " · NOT redacted");
        status.setText(why == null ? size : "<html>" + Ui.html(size) + "<br><b>Cannot send:</b> " + Ui.html(why) + "</html>");
    }

    void send() {
        AiProvider p = (AiProvider) provider.getSelectedItem();
        PromptTemplate t = (PromptTemplate) template.getSelectedItem();
        if (p == null || t == null || built == null) return;
        if (AiService.refusal(ctx, endpoint) != null || p.unavailableReason() != null) return;
        AiService.send(ctx, endpoint, t, scenario == null ? null : scenario.ruleId(), built, p, onResult);
        dispose();
    }
}
