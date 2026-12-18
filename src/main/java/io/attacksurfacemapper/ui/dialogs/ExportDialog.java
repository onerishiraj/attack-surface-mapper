package io.attacksurfacemapper.ui.dialogs;

import io.attacksurfacemapper.export.DataFormats;
import io.attacksurfacemapper.export.ExportBuilder;
import io.attacksurfacemapper.export.ExportData;
import io.attacksurfacemapper.export.ExportOptions;
import io.attacksurfacemapper.export.GraphFormats;
import io.attacksurfacemapper.export.HtmlReport;
import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.layout.Scene;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.ui.Theme;
import io.attacksurfacemapper.ui.Ui;
import io.attacksurfacemapper.ui.UiContext;

import javax.swing.BorderFactory;
import javax.swing.ButtonGroup;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JRadioButton;
import javax.swing.JSpinner;
import javax.swing.SpinnerNumberModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Window;
import java.io.File;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.HashSet;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Export: format, scope, redaction (on by default) and evidence. Nothing is written until the operator picks a
 * file; nothing is ever sent anywhere.
 */
public final class ExportDialog extends JDialog {
    public enum Format {
        BUNDLE("Project bundle (.zip) — re-importable", "zip", false, true),
        JSON(io.attacksurfacemapper.Product.NAME + " JSON (.json) — re-importable", "json", false, true),
        CSV("CSV tables (.zip)", "zip", false, false),
        HAR("HAR evidence (.har)", "har", false, true),
        HTML("Offline HTML report (.html)", "html", true, false),
        SVG("Map as SVG (.svg)", "svg", true, false),
        PNG("Map as PNG (.png)", "png", true, false),
        PDF("Map as PDF (.pdf)", "pdf", true, false),
        GRAPHML("GraphML (.graphml)", "graphml", true, false),
        DOT("Graphviz DOT (.dot)", "dot", true, false),
        MERMAID("Mermaid (.mmd)", "mmd", true, false);

        final String label, ext;
        final boolean graph, evidence;

        Format(String label, String ext, boolean graph, boolean evidence) {
            this.label = label;
            this.ext = ext;
            this.graph = graph;
            this.evidence = evidence;
        }

        @Override public String toString() { return label; }
    }

    private final UiContext ctx;
    private final EndpointFilter filter;
    private final Supplier<Scene> scene;
    private final String viewTitle;
    private final JComboBox<Format> format = new JComboBox<>(Format.values());
    private final JRadioButton all = new JRadioButton("Whole project", true);
    private final JRadioButton filtered = new JRadioButton("Endpoints matching this window's filters");
    private final JRadioButton selected = new JRadioButton("Selected endpoints");
    private final JCheckBox redact = new JCheckBox("Redact secrets (tokens, cookies, passwords, API keys)", true);
    private final JCheckBox evidence = new JCheckBox("Include HTTP evidence (request/response messages)");
    private final JSpinner perEndpoint = new JSpinner(new SpinnerNumberModel(3, 1, 50, 1));
    private final JCheckBox notes = new JCheckBox("Include notes, test notes and finding descriptions", true);
    private final JLabel hint = Ui.plain(" ");

    public ExportDialog(Window owner, UiContext ctx, EndpointFilter filter, Supplier<Scene> scene, String viewTitle) {
        super(io.attacksurfacemapper.ui.Ui.owner(owner, ctx), "Export", ModalityType.APPLICATION_MODAL);
        this.ctx = ctx;
        this.filter = filter;
        this.scene = scene;
        this.viewTitle = viewTitle;
        JPanel p = new JPanel(new GridBagLayout());
        Ui.pad(p, 10, 12);
        GridBagConstraints g = new GridBagConstraints();
        g.gridx = 0;
        g.gridy = 0;
        g.anchor = GridBagConstraints.WEST;
        g.fill = GridBagConstraints.HORIZONTAL;
        g.weightx = 1;
        g.insets = new Insets(3, 3, 3, 3);
        p.add(new JLabel("Format"), g);
        g.gridy++;
        p.add(format, g);
        g.gridy++;
        p.add(hint, g);
        g.gridy++;
        p.add(new JLabel("Scope"), g);
        ButtonGroup bg = new ButtonGroup();
        for (JRadioButton b : new JRadioButton[]{all, filtered, selected}) {
            bg.add(b);
            g.gridy++;
            p.add(b, g);
        }
        selected.setEnabled(!ctx.selection.selected().isEmpty());
        selected.setText("Selected endpoints (" + ctx.selection.selected().size() + ")");
        g.gridy++;
        p.add(new JLabel("Content"), g);
        g.gridy++;
        p.add(redact, g);
        g.gridy++;
        p.add(notes, g);
        JPanel ev = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        ev.add(evidence);
        ev.add(new JLabel("  newest per endpoint: "));
        ev.add(perEndpoint);
        g.gridy++;
        p.add(ev, g);
        g.gridy++;
        p.add(Ui.muted("<html>Exports are written only to the file you choose. Back up a project from Projects… for a complete local copy.</html>",
                ctx.theme()), g);
        add(p, BorderLayout.CENTER);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        buttons.add(Ui.button("Cancel", null, e -> dispose()));
        var go = Ui.button("Export…", null, e -> export());
        buttons.add(go);
        getRootPane().setDefaultButton(go);
        add(buttons, BorderLayout.SOUTH);
        Ui.bindKey(getRootPane(), "ESCAPE", "close", this::dispose);
        format.addActionListener(e -> update());
        evidence.addActionListener(e -> update());
        redact.addActionListener(e -> {
            if (!redact.isSelected() && JOptionPane.showConfirmDialog(this,
                    "Without redaction the export can contain session cookies, bearer tokens, passwords and API keys from the target.\n"
                            + "Only do this for your own secure storage. Continue?", "Export without redaction",
                    JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.OK_OPTION) redact.setSelected(true);
            update();
        });
        update();
        pack();
        setLocationRelativeTo(owner);
    }

    private void update() {
        Format f = (Format) format.getSelectedItem();
        evidence.setEnabled(f.evidence);
        perEndpoint.setEnabled(f.evidence && evidence.isSelected());
        if (f == Format.HAR && !evidence.isSelected()) evidence.setSelected(true);
        hint.setText(f.graph ? "Draws the map as shown in the current view (" + viewTitle + ")." : f.evidence
                ? "Data and, if chosen, HTTP messages." : "Endpoints, parameters, relationships, tests and findings.");
        hint.setForeground(ctx.theme().muted);
    }

    ExportOptions options() {
        Set<String> ids = null;
        String label = "Whole project";
        if (filtered.isSelected()) {
            Set<String> s = new HashSet<>();
            ctx.model().read(() -> {
                for (Endpoint e : ctx.model().endpoints()) if (filter.matches(ctx.model(), e)) s.add(e.id());
                return null;
            });
            ids = s;
            label = "Filtered (" + s.size() + " endpoints)";
        } else if (selected.isSelected()) {
            ids = Set.copyOf(ctx.selection.selected());
            label = "Selection (" + ids.size() + " endpoints)";
        }
        Format f = (Format) format.getSelectedItem();
        return new ExportOptions(label, ids, redact.isSelected(), f.evidence && evidence.isSelected(), (Integer) perEndpoint.getValue(),
                notes.isSelected());
    }

    private void export() {
        Format f = (Format) format.getSelectedItem();
        String base = (ctx.app.current() == null ? "attack-surface-mapper" : ctx.app.current().name()).replaceAll("[^A-Za-z0-9._-]+", "-");
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new File(base + (f == Format.CSV ? "-csv" : "") + "." + f.ext));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        Path target = fc.getSelectedFile().toPath();
        if (!target.getFileName().toString().contains(".")) target = target.resolveSibling(target.getFileName() + "." + f.ext);
        if (Files.exists(target) && JOptionPane.showConfirmDialog(this, target.getFileName() + " exists. Replace it?", "Export",
                JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) return;
        ExportOptions o = options();
        Scene s = f.graph || f == Format.HTML ? scene.get() : null;
        Theme theme = ctx.theme();
        Path out = target;
        String project = ctx.app.current() == null ? io.attacksurfacemapper.Product.NAME : ctx.app.current().name();
        ctx.background(this, "Export", () -> {
            ExportData d = ExportBuilder.build(ctx.model(), ctx.app.store(), project, o);
            write(f, d, s, theme, out);
            return d;
        }, d -> {
            int n = d.redactions().values().stream().mapToInt(Integer::intValue).sum();
            JOptionPane.showMessageDialog(this, "Exported to " + out + "\n" + (d.redacted()
                    ? "Redaction on: " + n + " value(s) replaced" + (n == 0 ? "" : " " + d.redactions())
                    : "Redaction OFF: the file may contain secrets."), "Export", JOptionPane.INFORMATION_MESSAGE);
            dispose();
        });
    }

    /** Writes to a temporary file next to the target and moves it into place, so a failed export never leaves a partial file. */
    public static void write(Format f, ExportData d, Scene s, Theme t, Path target) throws Exception {
        Path tmp = Files.createTempFile(target.toAbsolutePath().getParent(), "." + io.attacksurfacemapper.Product.SLUG + "-export-", ".tmp");
        try {
            try (OutputStream out = Files.newOutputStream(tmp)) {
                switch (f) {
                    case BUNDLE -> DataFormats.bundle(d, out);
                    case JSON -> DataFormats.json(d, out);
                    case CSV -> DataFormats.csvZip(d, out);
                    case HAR -> DataFormats.har(d, out);
                    case HTML -> out.write(HtmlReport.render(d, s, t).getBytes(StandardCharsets.UTF_8));
                    case SVG -> out.write(GraphFormats.svg(s, t, d.redacted()).getBytes(StandardCharsets.UTF_8));
                    case PNG -> GraphFormats.png(s, t, out);
                    case PDF -> GraphFormats.pdf(s, t, d.projectName() + " - " + d.options().scopeLabel(), out);
                    case GRAPHML -> out.write(GraphFormats.graphml(s, d.redacted()).getBytes(StandardCharsets.UTF_8));
                    case DOT -> out.write(GraphFormats.dot(s, d.redacted()).getBytes(StandardCharsets.UTF_8));
                    case MERMAID -> out.write(GraphFormats.mermaid(s, d.redacted()).getBytes(StandardCharsets.UTF_8));
                }
            }
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

}
