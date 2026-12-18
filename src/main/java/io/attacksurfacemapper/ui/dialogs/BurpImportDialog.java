package io.attacksurfacemapper.ui.dialogs;

import io.attacksurfacemapper.capture.HistorySource;
import io.attacksurfacemapper.capture.ImportProgress;
import io.attacksurfacemapper.capture.RecordImporter;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;

import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Window;
import java.util.Map;

/** Preview → confirm → import with progress and cancel. Reads Burp's existing data; sends nothing. */
public final class BurpImportDialog extends JDialog {
    private final UiContext ctx;
    private final HistorySource source;
    private final JLabel previewText = new JLabel("Reading Burp history…");
    private final JCheckBox proxy = new JCheckBox("Proxy history", true);
    private final JCheckBox siteMap = new JCheckBox("Site map (unanswered entries become 'referenced')", true);
    private final JCheckBox issues = new JCheckBox("Scanner issues as unverified findings (Professional)", false);
    private final JCheckBox inScope = new JCheckBox("In-scope items only", true);
    private final JProgressBar progress = new JProgressBar();
    private final JButton start;
    private final JButton cancel;
    private ImportProgress running;

    public BurpImportDialog(Window owner, UiContext ctx, HistorySource source) {
        super(io.attacksurfacemapper.ui.Ui.owner(owner, ctx), "Import from Burp", ModalityType.MODELESS);
        this.ctx = ctx;
        this.source = source;
        JPanel body = new JPanel();
        body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));
        Ui.pad(body, 10, 12);
        body.add(previewText);
        body.add(proxy);
        body.add(siteMap);
        body.add(issues);
        body.add(inScope);
        issues.setEnabled(ctx.host.professional());
        if (!ctx.host.professional()) issues.setToolTipText("Scanner issues are not available in Burp Community");
        progress.setStringPainted(true);
        progress.setString("Not started");
        body.add(progress);
        add(body, BorderLayout.CENTER);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        cancel = Ui.button("Close", null, e -> {
            if (running != null) running.cancel();
            else dispose();
        });
        start = Ui.button("Import", null, e -> run());
        start.setEnabled(false);
        buttons.add(cancel);
        buttons.add(start);
        add(buttons, BorderLayout.SOUTH);
        setSize(560, 330);
        setLocationRelativeTo(owner);
        ctx.background(this, "Reading Burp history", () -> source.preview(ctx.app.scope(), ctx.app.captureSettings().maxBodyBytes()), p -> {
            previewText.setText("<html>Proxy history: " + p.proxyTotal() + " items, " + p.proxyInScope() + " in scope ("
                    + p.proxyWithoutResponse() + " without response)<br>Site map: " + p.siteMapTotal() + " items, " + p.siteMapInScope()
                    + " in scope (" + p.siteMapWithoutResponse() + " unanswered)<br>Origins: " + p.origins().size()
                    + " · estimated storage ≈ " + Ui.bytes(p.estimatedBytes())
                    + (p.issuesNote() != null ? "<br>" + Ui.html(p.issuesNote()) : "<br>Scanner issues: " + p.issues())
                    + "<br>Duplicates already in the project are skipped.</html>");
            start.setEnabled(true);
        });
    }

    private void run() {
        start.setEnabled(false);
        cancel.setText("Cancel");
        ImportProgress pr = new ImportProgress((done, total, phase) -> SwingUtilities.invokeLater(() -> {
            if (total < 0) { // streaming: total unknown, show a running count
                progress.setIndeterminate(true);
                progress.setString(phase + ": " + done + " items read");
            } else {
                progress.setIndeterminate(false);
                progress.setMaximum((int) Math.max(1, total));
                progress.setValue((int) done);
                progress.setString(phase + ": " + done + " / " + total);
            }
        }));
        running = pr;
        HistorySource.Options o = new HistorySource.Options(proxy.isSelected(), siteMap.isSelected(), issues.isSelected(),
                inScope.isSelected(), ctx.app.captureSettings().maxBodyBytes());
        ctx.background(this, "Import from Burp", () -> {
            RecordImporter sink = ctx.app.newImporter(false);
            HistorySource.Result r = source.run(o, sink, ctx.model(), ctx.app.scope(), pr);
            ctx.app.saveNow();
            return r;
        }, r -> {
            running = null;
            progress.setIndeterminate(false);
            cancel.setText("Close");
            Map<RecordImporter.Outcome, Long> c = r.counts();
            progress.setString((r.cancelled() ? "Cancelled — kept what was imported. " : "Done. ")
                    + c.getOrDefault(RecordImporter.Outcome.ADDED, 0L) + " added, "
                    + c.getOrDefault(RecordImporter.Outcome.REFERENCE, 0L) + " referenced, "
                    + c.getOrDefault(RecordImporter.Outcome.DUPLICATE, 0L) + " duplicates"
                    + (r.issuesImported() > 0 ? ", " + r.issuesImported() + " issues" : ""));
            if (r.note() != null) previewText.setText(r.note());
            ctx.refresher.flushNow();
        });
    }
}
