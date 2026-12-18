package io.attacksurfacemapper.ui.panels;

import io.attacksurfacemapper.assessment.Finding;
import io.attacksurfacemapper.assessment.Severity;
import io.attacksurfacemapper.assessment.TestResult;
import io.attacksurfacemapper.assessment.TestStatus;
import io.attacksurfacemapper.domain.Ids;
import io.attacksurfacemapper.model.Annotation;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.security.AuthSummary;
import io.attacksurfacemapper.security.Scenario;
import io.attacksurfacemapper.security.ScenarioEngine;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;

import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import javax.swing.table.AbstractTableModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;

/**
 * Inspector "Security" tab: what was observed about authentication and tokens, then the test ideas the rules derive
 * from it, grouped by OWASP category. Everything is passive; actions only change the project (tests, findings,
 * dismissals) and are undoable.
 */
public final class SecurityPanel extends JPanel {
    private final UiContext ctx;
    private String endpointId;
    private List<Scenario> scenarios = List.of();
    private Set<String> dismissed = Set.of();
    private final Model model = new Model();
    private final JTable table = new JTable(model);
    private final JTextArea auth = new JTextArea(8, 30);
    private final JTextArea details = new JTextArea(8, 30);
    private final JCheckBox showDismissed = new JCheckBox("Show dismissed");
    private final JLabel status = new JLabel(" ");
    private final JButton tested, finding, dismiss, ask;
    private Consumer<Scenario> askAi;
    private final javax.swing.DefaultListModel<io.attacksurfacemapper.assessment.AiAnalysis> analyses = new javax.swing.DefaultListModel<>();
    final javax.swing.JList<io.attacksurfacemapper.assessment.AiAnalysis> analysisList = new javax.swing.JList<>(analyses);
    final JTextArea analysisText = new JTextArea(8, 30);
    private final javax.swing.JTabbedPane lowerTabs = new javax.swing.JTabbedPane();
    private final JButton analyze, copyAi, findingAi, deleteAi;

    public SecurityPanel(UiContext ctx) {
        super(new BorderLayout());
        this.ctx = ctx;
        auth.setEditable(false);
        auth.setFont(ctx.theme().mono);
        auth.getAccessibleContext().setAccessibleName("Authentication and tokens observed for this endpoint");
        details.setEditable(false);
        details.setLineWrap(true);
        details.setWrapStyleWord(true);
        details.getAccessibleContext().setAccessibleName("Scenario evidence and test steps");
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.getAccessibleContext().setAccessibleName("Test scenarios for this endpoint");
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) showDetails();
        });
        table.getColumnModel().getColumn(0).setPreferredWidth(60);
        table.getColumnModel().getColumn(1).setPreferredWidth(90);
        table.getColumnModel().getColumn(2).setPreferredWidth(260);
        showDismissed.addActionListener(e -> reload());

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.muted("Auth & tokens", ctx.theme()), BorderLayout.NORTH);
        top.add(new JScrollPane(auth), BorderLayout.CENTER);

        JPanel mid = new JPanel(new BorderLayout());
        JPanel head = new JPanel(new io.attacksurfacemapper.ui.WrapLayout(FlowLayout.LEFT, 4, 2));
        head.add(Ui.muted("Test ideas – not findings. Derived offline from observed traffic; nothing is sent.", ctx.theme()));
        head.add(showDismissed);
        if (ctx.host.professional()) {
            javax.swing.JLabel scanner = Ui.muted("Configuration observations are also Burp scanner issues", ctx.theme());
            scanner.setToolTipText("<html>In Burp Professional, cookie flags, security headers, CORS, error and version disclosure, secrets in URLs,<br>"
                    + "cleartext credentials and cacheable sensitive responses are also reported as Burp scanner issues<br>"
                    + "(Dashboard / Target → Issues) whenever Burp passively audits the traffic, for example in a scan or a live audit task.</html>");
            head.add(scanner);
        }
        mid.add(head, BorderLayout.NORTH);
        analysisText.setEditable(false);
        analysisText.setLineWrap(true);
        analysisText.setWrapStyleWord(true);
        analysisText.getAccessibleContext().setAccessibleName("AI output, unverified");
        analysisList.getAccessibleContext().setAccessibleName("AI analyses of this endpoint");
        analysisList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        analysisList.setCellRenderer(new javax.swing.DefaultListCellRenderer() {
            @Override
            public java.awt.Component getListCellRendererComponent(javax.swing.JList<?> l, Object v, int i, boolean sel, boolean f) {
                io.attacksurfacemapper.assessment.AiAnalysis a = (io.attacksurfacemapper.assessment.AiAnalysis) v;
                String t = a == null ? "" : Ui.shortTime(a.created()) + " · " + a.templateName() + " · " + a.provider()
                        + (a.failed() ? " · failed" : "") + (a.redacted() ? "" : " · unredacted");
                return super.getListCellRendererComponent(l, t, i, sel, f);
            }
        });
        analysisList.addListSelectionListener(e -> { if (!e.getValueIsAdjusting()) showAnalysis(); });
        JPanel aiPane = new JPanel(new BorderLayout());
        JScrollPane listScroll = new JScrollPane(analysisList);
        listScroll.setPreferredSize(new java.awt.Dimension(200, 70));
        aiPane.add(listScroll, BorderLayout.NORTH);
        aiPane.add(new JScrollPane(analysisText), BorderLayout.CENTER);
        JPanel aiButtons = new JPanel(new io.attacksurfacemapper.ui.WrapLayout(FlowLayout.LEFT, 4, 2));
        JButton[] an = new JButton[1];
        an[0] = Ui.button("Analyze with AI ▾", "Choose a prompt; you review exactly what is sent before sending", e -> {
            if (endpointId == null) return;
            javax.swing.JPopupMenu pm = new javax.swing.JPopupMenu();
            for (java.awt.Component c : io.attacksurfacemapper.ui.AiMenu.analyze(ctx, this, endpointId).getMenuComponents()) pm.add(c);
            pm.show(an[0], 0, an[0].getHeight());
        });
        analyze = an[0];
        copyAi = Ui.button("Copy", "Copy this AI output", e -> copyAnalysis());
        findingAi = Ui.button("Create finding", "Create an unverified finding from this AI output", e -> findingFromAnalysis());
        deleteAi = Ui.button("Delete", "Delete this AI analysis (undoable)", e -> deleteAnalysis());
        aiButtons.add(analyze);
        aiButtons.add(copyAi);
        aiButtons.add(findingAi);
        aiButtons.add(deleteAi);
        aiPane.add(aiButtons, BorderLayout.SOUTH);
        lowerTabs.addTab("Details", new JScrollPane(details));
        lowerTabs.addTab("AI analyses", aiPane);
        JSplitPane lower = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(table), lowerTabs);
        lower.setResizeWeight(0.5);
        lower.setBorder(null);
        mid.add(lower, BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, top, mid);
        split.setResizeWeight(0.35);
        split.setBorder(null);
        add(split, BorderLayout.CENTER);

        JPanel buttons = new JPanel(new io.attacksurfacemapper.ui.WrapLayout(FlowLayout.LEFT, 4, 3));
        tested = Ui.button("Mark tested", "Record the linked checklist category as passed for this endpoint (any role)", e -> markTested());
        finding = Ui.button("Create finding", "Create an unverified finding from this scenario", e -> createFinding());
        dismiss = Ui.button("Dismiss", "Hide this scenario for this endpoint (undoable)", e -> toggleDismiss());
        ask = Ui.button("Ask AI…", "Send this scenario with the endpoint to an AI model (preview first)", e -> {
            Scenario s = selected();
            if (s != null && askAi != null) askAi.accept(s);
        });
        boolean anyAi = !ctx.host.aiProviders().isEmpty();
        ask.setVisible(anyAi);
        if (anyAi) askAi = sc -> io.attacksurfacemapper.ui.AiMenu.open(ctx, this, sc.endpointId(), io.attacksurfacemapper.ai.PromptLibrary.load(ctx.app.prefs())
                .stream().filter(t -> t.id().equals("scenario")).findFirst().orElse(null), sc, this::analysisDone);
        buttons.add(tested);
        buttons.add(finding);
        buttons.add(dismiss);
        buttons.add(ask);
        buttons.add(status);
        add(buttons, BorderLayout.SOUTH);
        updateButtons();
    }

    /** Replaces the "Ask AI…" handler (null hides the button). */
    public void setAskAi(Consumer<Scenario> handler) {
        this.askAi = handler;
        ask.setVisible(handler != null);
    }

    public void show(String endpointId) {
        this.endpointId = endpointId;
        status.setText(" ");
        reload();
    }

    public void reload() {
        String keep = selected() == null ? null : selected().ruleId();
        ProjectModel m = ctx.model();
        Endpoint e = endpointId == null ? null : m.read(() -> m.endpoint(endpointId));
        if (e == null) {
            scenarios = List.of();
            dismissed = Set.of();
            auth.setText("");
        } else {
            List<Scenario> all = m.read(() -> ScenarioEngine.evaluate(m, e));
            dismissed = m.read(() -> m.annotation(e.id()).dismissed());
            List<Scenario> shown = new ArrayList<>();
            for (Scenario s : all) if (showDismissed.isSelected() || !dismissed.contains(s.ruleId())) shown.add(s);
            shown.sort(Comparator.comparing((Scenario s) -> s.owasp().ordinal()).thenComparing(s -> -s.confidence().ordinal()).thenComparing(Scenario::title));
            scenarios = shown;
            String a = m.read(() -> AuthSummary.describe(e));
            if (!a.equals(auth.getText())) {
                auth.setText(a);
                auth.setCaretPosition(0);
            }
        }
        reloadAnalyses();
        model.fireTableDataChanged();
        int row = 0;
        for (int i = 0; i < scenarios.size(); i++) if (scenarios.get(i).ruleId().equals(keep)) row = i;
        if (!scenarios.isEmpty()) table.setRowSelectionInterval(row, row);
        showDetails();
    }

    public List<Scenario> scenarios() { return scenarios; }

    public void select(String ruleId) {
        for (int i = 0; i < scenarios.size(); i++) {
            if (scenarios.get(i).ruleId().equals(ruleId)) table.setRowSelectionInterval(i, i);
        }
    }

    private Scenario selected() {
        int r = table.getSelectedRow();
        return r < 0 || r >= scenarios.size() ? null : scenarios.get(r);
    }

    private void showDetails() {
        Scenario s = selected();
        if (s == null) {
            details.setText(endpointId == null ? "" : "No test ideas for this endpoint from the observed traffic.");
        } else {
            StringBuilder b = new StringBuilder();
            b.append(s.title()).append("  [").append(s.confidence()).append(" signal]\n");
            b.append(s.owasp().label());
            if (s.api() != null) b.append(" · ").append(s.api());
            b.append("\nChecklist: ").append(categoryName(s.categoryId()));
            if (dismissed.contains(s.ruleId())) b.append("   (dismissed)");
            b.append("\n\nWhy this endpoint\n");
            s.evidence().forEach(x -> b.append("  • ").append(x).append('\n'));
            b.append("\nWhat to try\n");
            for (int i = 0; i < s.steps().size(); i++) b.append("  ").append(i + 1).append(". ").append(s.steps().get(i)).append('\n');
            b.append("\nThis is a test idea, not a finding. Confirm manually before reporting.");
            details.setText(b.toString());
            details.setCaretPosition(0);
        }
        updateButtons();
    }

    private void reloadAnalyses() {
        ProjectModel m = ctx.model();
        io.attacksurfacemapper.assessment.AiAnalysis keep = analysisList.getSelectedValue();
        List<io.attacksurfacemapper.assessment.AiAnalysis> as = endpointId == null ? List.of() : m.read(() -> m.analysesFor(endpointId));
        boolean same = as.size() == analyses.size();
        for (int i = 0; same && i < as.size(); i++) same = as.get(i).equals(analyses.get(i));
        if (!same) {
            analyses.clear();
            as.forEach(analyses::addElement);
            int idx = keep == null ? 0 : Math.max(0, as.indexOf(keep));
            if (!as.isEmpty()) analysisList.setSelectedIndex(idx);
        }
        lowerTabs.setTitleAt(1, as.isEmpty() ? "AI analyses" : "AI analyses (" + as.size() + ")");
        String why = io.attacksurfacemapper.ai.AiService.unavailable(ctx);
        analyze.setEnabled(endpointId != null && why == null);
        analyze.setToolTipText(why != null ? why : "Choose a prompt; you review exactly what is sent before sending");
        showAnalysis();
    }

    /** Shows the AI analyses tab. */
    public void showAiTab() { lowerTabs.setSelectedIndex(1); }

    private void analysisDone(io.attacksurfacemapper.assessment.AiAnalysis a) {
        if (a.endpointId().equals(endpointId)) {
            reloadAnalyses();
            analysisList.setSelectedValue(a, true);
            lowerTabs.setSelectedIndex(1);
        }
        status.setText(a.failed() ? "AI analysis failed – see AI analyses" : "AI analysis saved");
    }

    private void showAnalysis() {
        io.attacksurfacemapper.assessment.AiAnalysis a = analysisList.getSelectedValue();
        boolean has = a != null;
        copyAi.setEnabled(has && !a.failed());
        findingAi.setEnabled(has && !a.failed());
        deleteAi.setEnabled(has);
        if (!has) {
            analysisText.setText(analyses.isEmpty() ? "No AI analyses yet. Use \"Analyze with AI\" to review a prompt and send it." : "");
            return;
        }
        StringBuilder b = new StringBuilder();
        b.append("AI output – unverified. Treat as suggestions and confirm manually before reporting.\n");
        b.append(a.templateName()).append(" · ").append(a.provider()).append(" · ").append(Ui.time(a.created()))
                .append(a.redacted() ? " · sent redacted" : " · sent UNREDACTED").append(" · ").append(a.promptChars()).append(" characters\n\n");
        b.append(a.failed() ? "Failed: " + a.error() : a.response());
        String text = b.toString();
        if (!text.equals(analysisText.getText())) {
            analysisText.setText(text);
            analysisText.setCaretPosition(0);
        }
    }

    void copyAnalysis() {
        io.attacksurfacemapper.assessment.AiAnalysis a = analysisList.getSelectedValue();
        if (a == null || a.failed()) return;
        java.awt.Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new java.awt.datatransfer.StringSelection(a.response()), null);
        status.setText("AI output copied");
    }

    void findingFromAnalysis() {
        io.attacksurfacemapper.assessment.AiAnalysis a = analysisList.getSelectedValue();
        if (a == null || a.failed()) return;
        ProjectModel m = ctx.model();
        Endpoint e = m.read(() -> m.endpoint(a.endpointId()));
        Scenario sc = a.scenarioRule() == null ? null : ScenarioEngine.rule(a.scenarioRule()) == null ? null
                : scenarios.stream().filter(x -> x.ruleId().equals(a.scenarioRule())).findFirst().orElse(null);
        long now = System.currentTimeMillis();
        String title = (sc != null ? sc.title() : a.templateName()) + " – " + (e == null ? "" : e.method() + " " + e.displayPath());
        String desc = "Suggested by " + a.provider() + " (\"" + a.templateName() + "\", " + Ui.time(a.created())
                + "). AI output, not verified.\n\n" + a.response();
        Finding f = new Finding(Ids.random("f"), title, Severity.LOW, Finding.Verification.UNVERIFIED, Finding.Source.MANUAL,
                List.of(a.endpointId()), null, sc == null ? null : sc.categoryId(), desc, "", List.of(), List.of(), null, now, now);
        m.write(() -> m.putFinding(f));
        ctx.undo.push("Finding from AI output", () -> m.write(() -> m.removeFinding(f.id())), () -> m.write(() -> m.putFinding(f)));
        status.setText("Unverified finding created – edit it in Findings");
        ctx.refresher.flushNow();
    }

    void deleteAnalysis() {
        io.attacksurfacemapper.assessment.AiAnalysis a = analysisList.getSelectedValue();
        if (a == null) return;
        ProjectModel m = ctx.model();
        m.write(() -> m.removeAnalysis(a.id()));
        ctx.undo.push("Delete AI analysis", () -> m.write(() -> m.putAnalysis(a)), () -> m.write(() -> m.removeAnalysis(a.id())));
        reloadAnalyses();
        ctx.refresher.flushNow();
    }

    private String categoryName(String id) {
        ProjectModel m = ctx.model();
        return m.read(() -> m.categories().stream().filter(c -> c.id().equals(id)).map(c -> c.name()).findFirst().orElse(id));
    }

    private void updateButtons() {
        Scenario s = selected();
        boolean has = s != null;
        tested.setEnabled(has);
        finding.setEnabled(has);
        dismiss.setEnabled(has);
        String aiWhy = io.attacksurfacemapper.ai.AiService.unavailable(ctx);
        ask.setEnabled(has && aiWhy == null);
        ask.setToolTipText(aiWhy != null ? aiWhy : "Send this scenario with the endpoint to an AI model (preview first)");
        dismiss.setText(has && dismissed.contains(s.ruleId()) ? "Restore" : "Dismiss");
    }

    void markTested() {
        Scenario s = selected();
        if (s == null) return;
        ProjectModel m = ctx.model();
        String key = TestResult.key(s.endpointId(), TestResult.ANY_ROLE, s.categoryId());
        TestResult before = m.read(() -> m.test(key));
        String note = before == null || before.note().isBlank() ? "Scenario checked: " + s.title()
                : before.note().contains(s.title()) ? before.note() : before.note() + "; " + s.title();
        TestResult after = new TestResult(s.endpointId(), TestResult.ANY_ROLE, s.categoryId(),
                before != null && before.status() == TestStatus.FINDING ? TestStatus.FINDING : TestStatus.PASS, note,
                before == null ? List.of() : before.evidenceRecordIds(), before == null ? null : before.severity(), System.currentTimeMillis());
        m.write(() -> m.putTest(after));
        ctx.undo.push("Mark scenario tested", () -> m.write(() -> {
            if (before == null) m.removeTest(key);
            else m.putTest(before);
        }), () -> m.write(() -> m.putTest(after)));
        status.setText("Recorded under " + categoryName(s.categoryId()) + " → " + after.status().shortLabel());
        ctx.refresher.flushNow();
    }

    void createFinding() {
        Scenario s = selected();
        if (s == null) return;
        ProjectModel m = ctx.model();
        Endpoint e = m.read(() -> m.endpoint(s.endpointId()));
        StringBuilder d = new StringBuilder("Created from the test idea \"" + s.title() + "\" (" + s.owasp().label()
                + (s.api() == null ? "" : ", " + s.api()) + "). Not verified yet.\n\nObserved:\n");
        s.evidence().forEach(x -> d.append("- ").append(x).append('\n'));
        long now = System.currentTimeMillis();
        Finding f = new Finding(Ids.random("f"), s.title() + " – " + (e == null ? "" : e.method() + " " + e.displayPath()),
                s.confidence() == Scenario.Confidence.HIGH ? Severity.MEDIUM : Severity.LOW, Finding.Verification.UNVERIFIED,
                Finding.Source.MANUAL, List.of(s.endpointId()), null, s.categoryId(), d.toString(), "", List.of(), List.of(), null, now, now);
        m.write(() -> m.putFinding(f));
        ctx.undo.push("Finding from scenario", () -> m.write(() -> m.removeFinding(f.id())), () -> m.write(() -> m.putFinding(f)));
        status.setText("Unverified finding created – edit it in Findings");
        ctx.refresher.flushNow();
    }

    void toggleDismiss() {
        Scenario s = selected();
        if (s == null) return;
        ProjectModel m = ctx.model();
        Annotation before = m.read(() -> m.annotation(s.endpointId()));
        boolean dismissNow = !before.dismissed().contains(s.ruleId());
        Annotation after = before.withDismissed(s.ruleId(), dismissNow);
        m.write(() -> m.putAnnotation(after));
        ctx.undo.push(dismissNow ? "Dismiss scenario" : "Restore scenario", () -> m.write(() -> m.putAnnotation(before)),
                () -> m.write(() -> m.putAnnotation(after)));
        status.setText(dismissNow ? "Dismissed (Show dismissed to see it again)" : "Restored");
        ctx.refresher.flushNow();
        reload();
    }

    private final class Model extends AbstractTableModel {
        private final String[] cols = {"Signal", "OWASP", "Scenario"};

        @Override public int getRowCount() { return scenarios.size(); }
        @Override public int getColumnCount() { return cols.length; }
        @Override public String getColumnName(int c) { return cols[c]; }

        @Override
        public Object getValueAt(int r, int c) {
            Scenario s = scenarios.get(r);
            return switch (c) {
                case 0 -> s.confidence().toString();
                case 1 -> s.owasp().name();
                default -> s.title() + (dismissed.contains(s.ruleId()) ? " (dismissed)" : "");
            };
        }
    }
}
