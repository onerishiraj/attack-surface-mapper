package io.attacksurfacemapper.ui.panels;

import io.attacksurfacemapper.assessment.Coverage;
import io.attacksurfacemapper.capture.CapturePipeline;
import io.attacksurfacemapper.capture.CaptureStats;
import io.attacksurfacemapper.domain.EvidenceLevel;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.ui.Theme;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;

import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import java.awt.FlowLayout;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/** One-line project summary with explicit definitions in tooltips. */
public final class SummaryStrip extends JPanel {
    private final UiContext ctx;
    private final JLabel endpoints = metric("Endpoints");
    private final JLabel referenced = metric("Referenced only");
    private final JLabel origins = metric("Origins");
    private final JLabel groups = metric("Functions");
    private final JLabel coverage = metric("Coverage");
    private final JLabel findings = metric("Open findings");
    private final JLabel capture = metric("Capture");

    public SummaryStrip(UiContext ctx) {
        super(new FlowLayout(FlowLayout.LEFT, 18, 4));
        this.ctx = ctx;
        Theme t = ctx.theme();
        setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, t.line));
        add(endpoints);
        add(referenced);
        add(origins);
        add(groups);
        add(coverage);
        add(findings);
        add(capture);
        referenced.setToolTipText("Endpoints known only from links, site-map stubs or specifications; never observed responding");
        endpoints.setToolTipText("Endpoints with at least one observed request (request-only or confirmed)");
        refresh();
    }

    private JLabel metric(String name) {
        JLabel l = Ui.plain(name + ": —");
        l.getAccessibleContext().setAccessibleName(name);
        return l;
    }

    public void refresh() {
        ProjectModel m = ctx.model();
        record S(int observed, int refs, int origins, int groups, Coverage.Result cov, long open) {}
        S s = m.read(() -> {
            int obs = 0, refs = 0;
            Set<String> o = new HashSet<>();
            for (Endpoint e : m.endpoints()) {
                if (e.evidence().compareTo(EvidenceLevel.REQUEST_ONLY) >= 0) obs++;
                else refs++;
                o.add(e.origin().key());
            }
            return new S(obs, refs, o.size(), m.groups().size(), Coverage.compute(m), m.findings().stream().filter(f -> f.open()).count());
        });
        endpoints.setText("Endpoints: " + Ui.count(s.observed()));
        referenced.setText("Referenced: " + Ui.count(s.refs()));
        origins.setText("Origins: " + s.origins());
        groups.setText("Functions: " + s.groups());
        coverage.setText(String.format(Locale.ROOT, "Coverage: %.0f%% (%d/%d)", s.cov().ratio() * 100, s.cov().coveredPairs(), s.cov().applicablePairs()));
        coverage.setToolTipText(s.cov().explain());
        findings.setText("Open findings: " + s.open());
        refreshCapture();
    }

    /** The capture status text and tooltip, as shown (for tests and accessibility checks). */
    public String captureText() { return capture.getText(); }
    public String captureTip() { return capture.getToolTipText(); }

    public void refreshCapture() {
        CapturePipeline p = ctx.app.pipeline();
        boolean paused = ctx.app.captureSettings().paused();
        if (p == null) {
            capture.setText("Capture: no project");
            return;
        }
        CaptureStats st = p.stats();
        String state = paused ? "paused" : "live";
        long dropped = st.dropped.get();
        long outOfScope = st.outOfScope.get();
        boolean nothingInScope = outOfScope > 0 && st.processed.get() == 0 && st.queueDepth == 0 && st.pending == 0;
        String tip = Ui.html(st.summary());
        if (nothingInScope) {
            capture.setText("Capture: " + state + " · nothing in scope (" + Ui.count(outOfScope) + " skipped)");
            tip += "<br><br><b>Every request so far was outside the capture scope.</b><br>"
                    + (ctx.app.captureSettings().scopeMode() == io.attacksurfacemapper.capture.CaptureSettings.ScopeMode.BURP_SCOPE
                    ? "Add your target in Burp: Target → Site map → right-click the host → Add to scope,<br>"
                    + "or switch the scope to a domain list in <i>" + Ui.html(ctx.host.captureSettingsLocation()) + "</i>."
                    : "Add the target's domain to the scope in <i>" + Ui.html(ctx.host.captureSettingsLocation()) + "</i>.")
                    + "<br>Requests already in Burp's proxy history can be added with <i>Import…</i>.";
        } else {
            capture.setText("Capture: " + state + " · queue " + st.queueDepth + (outOfScope > 0 ? " · out of scope " + Ui.count(outOfScope) : "")
                    + (dropped > 0 ? " · dropped " + dropped : ""));
        }
        capture.setForeground(dropped > 0 ? Theme.hex(0xE5534B) : nothingInScope ? Theme.hex(0xC98A00) : paused ? ctx.theme().muted : getForeground());
        capture.setToolTipText("<html>" + tip + "</html>");
    }
}
