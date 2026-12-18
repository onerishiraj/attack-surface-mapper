package io.attacksurfacemapper.ui.panels;

import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.model.Annotation;
import io.attacksurfacemapper.model.ChangeKind;
import io.attacksurfacemapper.model.Edge;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.EvidenceRef;
import io.attacksurfacemapper.model.ParamStats;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.project.ProjectStore;
import io.attacksurfacemapper.ui.HostBridge;
import io.attacksurfacemapper.ui.Theme;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/** Details of the selected endpoint or relationship: facts, evidence (native Burp viewers), relations, notes. */
public final class InspectorPanel extends JPanel {
    private final UiContext ctx;
    private final JLabel title = Ui.plain("Nothing selected");
    private final JLabel subtitle = Ui.plain(" ");
    private final JTextArea overview = text();
    private final RelationsPanel relations;
    private final TestsPanel tests;
    private final SecurityPanel security;
    private final MembershipPanel membership;
    private final DefaultListModel<ProjectStore.RecordRow> evidenceModel = new DefaultListModel<>();
    private final JList<ProjectStore.RecordRow> evidenceList = new JList<>(evidenceModel);
    private final HostBridge.MessageViewer requestViewer;
    private final HostBridge.MessageViewer responseViewer;
    private final JButton repeater;
    private final JButton intruder;
    private final JTextField label = new JTextField();
    private final JTextArea notes = new JTextArea(6, 20);
    private final JTextField tags = new JTextField();
    private final JCheckBox bookmark = new JCheckBox("Bookmarked");
    private final JCheckBox hidden = new JCheckBox("Hidden from views");
    private final JTabbedPane tabs = new JTabbedPane();
    private String nodeId;
    private HttpRecord shown;
    private boolean loadingAnnotation;

    public InspectorPanel(UiContext ctx) {
        super(new BorderLayout());
        this.ctx = ctx;
        Theme t = ctx.theme();
        relations = new RelationsPanel(ctx);
        tests = new TestsPanel(ctx);
        security = new SecurityPanel(ctx);
        membership = new MembershipPanel(ctx);
        requestViewer = ctx.host.requestViewer();
        responseViewer = ctx.host.responseViewer();

        JPanel head = new JPanel();
        head.setLayout(new BoxLayout(head, BoxLayout.Y_AXIS));
        title.setFont(t.bold.deriveFont(t.bold.getSize2D() + 1f));
        subtitle.setForeground(t.muted);
        head.add(title);
        head.add(subtitle);
        Ui.pad(head, 8, 10);
        add(head, BorderLayout.NORTH);

        tabs.setTabLayoutPolicy(JTabbedPane.SCROLL_TAB_LAYOUT);
        tabs.addTab("Overview", new JScrollPane(overview));
        tabs.addTab("Evidence", evidencePanel());
        tabs.addTab("Tests", tests);
        tabs.addTab("Security", security);
        tabs.addTab("Relations", relations);
        tabs.addTab("Notes", notesPanel());
        add(tabs, BorderLayout.CENTER);

        repeater = Ui.button("Repeater", "Copies the stored request into a new Repeater tab. Nothing is sent until you send it there.",
                e -> send(true));
        intruder = Ui.button("Intruder", "Copies the stored request into Intruder. No attack starts automatically.", e -> send(false));
        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        actions.add(new JLabel("Send to"));
        actions.add(repeater);
        actions.add(intruder);
        add(actions, BorderLayout.SOUTH);
        setMinimumSize(new java.awt.Dimension(260, 200));
        setPreferredSize(new java.awt.Dimension(400, 600));
        show(null);
    }

    private static JTextArea text() {
        JTextArea a = new JTextArea();
        a.setEditable(false);
        a.setLineWrap(true);
        a.setWrapStyleWord(true);
        a.setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));
        return a;
    }

    private JPanel evidencePanel() {
        evidenceList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        evidenceList.setCellRenderer((list, r, index, sel, focus) -> {
            JLabel l = Ui.plain(Ui.time(r.time()) + "  " + (r.status() == null ? r.state().name().toLowerCase(Locale.ROOT).replace('_', ' ')
                    : String.valueOf(r.status())) + "  " + r.provenance().label() + (r.tool() == null ? "" : " · " + r.tool().label())
                    + (r.durationMs() == null ? "" : "  " + r.durationMs() + " ms") + (r.hasRequestBody() ? "" : "  (metadata only)"));
            l.setOpaque(true);
            l.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));
            l.setBackground(sel ? list.getSelectionBackground() : list.getBackground());
            l.setForeground(sel ? list.getSelectionForeground() : list.getForeground());
            return l;
        });
        evidenceList.addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) loadRecord(evidenceList.getSelectedValue());
        });
        evidenceList.getAccessibleContext().setAccessibleName("Observations of this endpoint");
        JTabbedPane msg = new JTabbedPane();
        msg.addTab("Request", requestViewer.component());
        msg.addTab("Response", responseViewer.component());
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(evidenceList), msg);
        split.setResizeWeight(0.25);
        split.setBorder(null);
        JPanel p = new JPanel(new BorderLayout());
        p.add(split, BorderLayout.CENTER);
        return p;
    }

    private JPanel notesPanel() {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        Ui.pad(p, 8, 10);
        p.add(left(new JLabel("Label")));
        p.add(left(label));
        p.add(Box.createVerticalStrut(6));
        p.add(left(new JLabel("Notes")));
        notes.setLineWrap(true);
        notes.setWrapStyleWord(true);
        JScrollPane ns = new JScrollPane(notes);
        p.add(left(ns));
        p.add(Box.createVerticalStrut(6));
        p.add(left(new JLabel("Tags (space or comma separated)")));
        p.add(left(tags));
        p.add(Box.createVerticalStrut(6));
        p.add(left(bookmark));
        p.add(left(hidden));
        p.add(Box.createVerticalStrut(10));
        p.add(left(new JLabel("Functions")));
        p.add(membership);
        p.add(Box.createVerticalGlue());
        label.getAccessibleContext().setAccessibleName("Endpoint label");
        notes.getAccessibleContext().setAccessibleName("Endpoint notes");
        tags.getAccessibleContext().setAccessibleName("Endpoint tags");
        FocusAdapter save = new FocusAdapter() {
            @Override
            public void focusLost(FocusEvent e) {
                saveAnnotation();
            }
        };
        label.addFocusListener(save);
        notes.addFocusListener(save);
        tags.addFocusListener(save);
        label.addActionListener(e -> saveAnnotation());
        tags.addActionListener(e -> saveAnnotation());
        bookmark.addActionListener(e -> saveAnnotation());
        hidden.addActionListener(e -> saveAnnotation());
        return p;
    }

    private static <T extends javax.swing.JComponent> T left(T c) {
        c.setAlignmentX(LEFT_ALIGNMENT);
        if (!(c instanceof JScrollPane)) c.setMaximumSize(new java.awt.Dimension(Integer.MAX_VALUE, c.getPreferredSize().height));
        return c;
    }

    public static Set<String> parseTags(String s) {
        return Arrays.stream(s.split("[\\s,]+")).map(x -> x.replaceFirst("^#", "").strip().toLowerCase(Locale.ROOT))
                .filter(x -> !x.isEmpty() && x.length() <= 64).limit(50).collect(Collectors.toCollection(LinkedHashSet::new));
    }

    private void saveAnnotation() {
        if (loadingAnnotation || nodeId == null) return;
        String id = nodeId;
        ProjectModel m = ctx.model();
        Annotation before = m.read(() -> m.annotation(id));
        String lbl = label.getText().strip();
        Annotation after = before.withLabel(lbl.isEmpty() ? null : lbl).withNotes(notes.getText()).withTags(parseTags(tags.getText()))
                .withBookmarked(bookmark.isSelected()).withHidden(hidden.isSelected());
        if (Objects.equals(before.label(), after.label()) && before.notes().equals(after.notes()) && before.tags().equals(after.tags())
                && before.bookmarked() == after.bookmarked() && before.hidden() == after.hidden()) return;
        m.write(() -> m.putAnnotation(after));
        ctx.undo.push("Edit notes", () -> m.write(() -> m.putAnnotation(before)), () -> m.write(() -> m.putAnnotation(after)));
        ctx.refresher.flushNow();
    }

    /** Shows an endpoint (or clears with null). */
    public void show(String endpointId) {
        if (!Objects.equals(endpointId, nodeId)) saveAnnotation();
        nodeId = endpointId;
        shown = null;
        evidenceModel.clear();
        requestViewer.clear();
        responseViewer.clear();
        ProjectModel m = ctx.model();
        Endpoint e = endpointId == null ? null : m.read(() -> m.endpoint(endpointId));
        boolean has = e != null;
        for (int i = 0; i < tabs.getTabCount(); i++) tabs.setEnabledAt(i, has);
        label.setEnabled(has);
        notes.setEnabled(has);
        tags.setEnabled(has);
        bookmark.setEnabled(has);
        hidden.setEnabled(has);
        updateSendButtons();
        if (!has) {
            title.setText(endpointId == null ? "Nothing selected" : "Not an endpoint");
            subtitle.setText("Select an endpoint in any view to inspect it");
            overview.setText("");
            relations.show(null);
            tests.show(null);
            security.show(null);
            membership.show(null);
            return;
        }
        title.setText(e.method() + " " + e.displayPath());
        subtitle.setText(e.origin().label() + " · " + e.resourceKind().label() + " · " + e.evidence().label());
        overview.setText(m.read(() -> describe(m, e)));
        overview.setCaretPosition(0);
        relations.show(e.id());
        tests.show(e.id());
        security.show(e.id());
        membership.show(e.id());
        loadAnnotation(m.read(() -> m.annotation(e.id())));
        loadEvidence(e.id());
    }

    private void loadAnnotation(Annotation a) {
        loadingAnnotation = true;
        try {
            label.setText(a.label() == null ? "" : a.label());
            notes.setText(a.notes());
            tags.setText(String.join(" ", a.tags()));
            bookmark.setSelected(a.bookmarked());
            hidden.setSelected(a.hidden());
        } finally {
            loadingAnnotation = false;
        }
    }

    static String describe(ProjectModel m, Endpoint e) {
        StringBuilder b = new StringBuilder();
        b.append("Endpoint\n  ").append(e.method()).append(' ').append(e.origin().label()).append(e.displayPath()).append('\n');
        if (e.operation() != null) b.append("  Operation: ").append(e.operation().label()).append('\n');
        b.append("  Kind: ").append(e.resourceKind().label()).append("    Evidence: ").append(e.evidence().label()).append('\n');
        b.append("  State-changing method: ").append(e.stateChanging() ? "yes" : "no").append("\n\n");
        b.append("Observations\n  Count: ").append(e.count()).append("    First: ").append(Ui.time(e.firstSeen()))
                .append("    Last: ").append(Ui.time(e.lastSeen())).append('\n');
        b.append("  Status codes: ");
        if (e.statusCounts().isEmpty()) b.append("none recorded");
        e.statusCounts().forEach((s, n) -> b.append(s == Endpoint.NO_RESPONSE ? "no response" : String.valueOf(s)).append(" ×").append(n).append("  "));
        b.append('\n');
        if (e.averageDurationMs() != null) b.append("  Duration (").append(e.durationSource()).append("): avg ")
                .append(e.averageDurationMs()).append(" ms, max ").append(e.maxDurationMs()).append(" ms\n");
        b.append("  Sources: ").append(e.provenance().stream().map(p -> p.label()).collect(Collectors.joining(", "))).append('\n');
        if (!e.tools().isEmpty()) b.append("  Tools: ").append(e.tools().stream().map(x -> x.label()).collect(Collectors.joining(", "))).append('\n');
        if (!e.contentTypes().isEmpty()) b.append("  Content types: ").append(String.join(", ", e.contentTypes())).append('\n');
        if (!e.sessions().isEmpty()) b.append("  Sessions: ").append(String.join(", ", e.sessions())).append('\n');
        if (!e.roles().isEmpty()) b.append("  Roles: ").append(e.roles().stream().map(r -> m.role(r) == null ? r : m.role(r).name())
                .collect(Collectors.joining(", "))).append('\n');
        b.append("\nExamples\n");
        for (String ex : e.examples()) b.append("  ").append(ex).append('\n');
        List<ParamStats> ps = e.params();
        b.append("\nParameters (").append(ps.size()).append(")\n");
        for (ParamStats p : ps) {
            b.append("  ").append(p.location().label()).append("  ").append(p.name()).append("  [").append(String.join("/", p.types()))
                    .append("] seen ").append(p.seen());
            if (p.sensitive()) b.append("  (sensitive: values not stored)");
            else if (!p.samples().isEmpty()) b.append("  e.g. ").append(String.join(", ", p.samples()));
            b.append('\n');
        }
        if (!e.responseFields().isEmpty()) {
            b.append("\nResponse fields (").append(e.responseFields().size()).append(")\n  ");
            b.append(String.join(", ", e.responseFields().stream().limit(200).toList())).append('\n');
        }
        List<String> groups = m.groups().stream().filter(g -> g.contains(e.id()))
                .map(g -> g.name + " (" + g.members.get(e.id()).status().name().toLowerCase(Locale.ROOT) + ")").toList();
        b.append("\nFunctional groups\n  ").append(groups.isEmpty() ? "uncategorized" : String.join(", ", groups)).append('\n');
        return b.toString();
    }

    static String relationsText(ProjectModel m, String id) {
        StringBuilder b = new StringBuilder();
        List<Edge> edges = m.edgesOf(id);
        if (edges.isEmpty()) return "No relationships recorded for this endpoint.";
        for (Edge ed : edges) {
            boolean out = ed.from().equals(id);
            Endpoint other = m.endpoint(out ? ed.to() : ed.from());
            String otherName = other == null ? "(container)" : other.method() + " " + other.origin().label() + other.displayPath();
            b.append(out ? "→ " : "← ").append(ed.type().label()).append(ed.heuristic() ? " (heuristic)" : "")
                    .append("  ").append(otherName).append('\n');
            b.append("   confidence ").append(ed.confidence().label()).append(", seen ").append(ed.count()).append("×, state ")
                    .append(ed.state().name().toLowerCase(Locale.ROOT));
            if (ed.qualifier() != null && !ed.qualifier().isEmpty()) b.append(", ").append(ed.qualifier());
            b.append('\n');
            for (EvidenceRef ev : ed.evidence().stream().limit(3).toList()) b.append("   evidence: ").append(ev.text()).append('\n');
            if (ed.note() != null && !ed.note().isEmpty()) b.append("   note: ").append(ed.note()).append('\n');
        }
        return b.toString();
    }

    private void loadEvidence(String endpointId) {
        ctx.background(this, "Loading evidence", () -> {
            ctx.app.saveNow();
            ProjectStore s = ctx.app.store();
            return s == null ? List.<ProjectStore.RecordRow>of() : s.records(endpointId, 200);
        }, rows -> {
            if (!endpointId.equals(nodeId)) return;
            evidenceModel.clear();
            rows.forEach(evidenceModel::addElement);
            if (!rows.isEmpty()) evidenceList.setSelectedIndex(0);
        });
    }

    private void loadRecord(ProjectStore.RecordRow row) {
        if (row == null) return;
        String forNode = nodeId;
        ctx.background(this, "Loading request", () -> ctx.app.store().loadRecord(row.id()), r -> {
            if (!Objects.equals(forNode, nodeId) || r == null) return;
            shown = r;
            requestViewer.show(r);
            responseViewer.show(r);
            updateSendButtons();
        });
    }

    private void updateSendButtons() {
        String reason = ctx.host.sendUnavailableReason(shown);
        repeater.setEnabled(reason == null);
        intruder.setEnabled(reason == null);
        repeater.setToolTipText(reason == null ? "Copies the stored request into a new Repeater tab. Nothing is sent automatically." : reason);
        intruder.setToolTipText(reason == null ? "Copies the stored request into Intruder. No attack starts automatically." : reason);
    }

    private void send(boolean toRepeater) {
        HttpRecord r = shown;
        if (r == null || ctx.host.sendUnavailableReason(r) != null) return;
        if (toRepeater) ctx.host.sendToRepeater(r, io.attacksurfacemapper.Product.NAME + ": " + r.request.method() + " " + r.request.url().path());
        else ctx.host.sendToIntruder(r);
    }

    public String nodeId() { return nodeId; }
    public TestsPanel tests() { return tests; }
    public SecurityPanel security() { return security; }
    public RelationsPanel relations() { return relations; }
    public String selectedTab() { return tabs.getTitleAt(tabs.getSelectedIndex()); }
    public void selectTab(String title) { tabs.setSelectedIndex(tabs.indexOfTab(title)); }

    /** Shows a relationship: its source endpoint with the Relations tab open and the edge selected. */
    public void showEdge(String edgeId) {
        io.attacksurfacemapper.model.Edge e = ctx.model().read(() -> ctx.model().edge(edgeId));
        if (e == null) return;
        String ep = ctx.model().read(() -> ctx.model().endpoint(e.from())) != null ? e.from() : e.to();
        if (!ep.equals(nodeId)) show(ep);
        tabs.setSelectedIndex(tabs.indexOfTab("Relations"));
        relations.select(edgeId);
    }

    public void refresh(Set<ChangeKind> kinds) {
        if (nodeId == null) return;
        if (kinds.contains(ChangeKind.ENDPOINTS) || kinds.contains(ChangeKind.EDGES) || kinds.contains(ChangeKind.GROUPS)
                || kinds.contains(ChangeKind.PROJECT)) {
            ProjectModel m = ctx.model();
            Endpoint e = m.read(() -> m.endpoint(nodeId));
            if (e == null) {
                show(null);
                return;
            }
            String ov = m.read(() -> describe(m, e));
            if (!ov.equals(overview.getText())) {
                int caret = Math.min(overview.getCaretPosition(), ov.length());
                overview.setText(ov);
                overview.setCaretPosition(caret);
            }
            relations.reload();
            if (kinds.contains(ChangeKind.GROUPS)) membership.rebuild();
        }
        if (kinds.contains(ChangeKind.ENDPOINTS) || kinds.contains(ChangeKind.ANNOTATIONS) || kinds.contains(ChangeKind.ROLES)
                || kinds.contains(ChangeKind.PROJECT) || kinds.contains(ChangeKind.ANALYSES)) security.reload();
        if (kinds.contains(ChangeKind.TESTS) || kinds.contains(ChangeKind.ROLES)) {
            if (kinds.contains(ChangeKind.ROLES)) tests.show(nodeId);
            else tests.refresh();
        }
        if (kinds.contains(ChangeKind.ANNOTATIONS) && !notes.hasFocus() && !label.hasFocus() && !tags.hasFocus()) {
            loadAnnotation(ctx.model().read(() -> ctx.model().annotation(nodeId)));
        }
    }
}
