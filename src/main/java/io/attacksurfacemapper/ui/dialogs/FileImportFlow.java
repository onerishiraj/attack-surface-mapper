package io.attacksurfacemapper.ui.dialogs;

import io.attacksurfacemapper.capture.RecordImporter;
import io.attacksurfacemapper.imports.FileImporters;
import io.attacksurfacemapper.imports.MapperImport;
import io.attacksurfacemapper.imports.ImportResult;
import io.attacksurfacemapper.ui.UiContext;

import javax.swing.JCheckBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JTextField;
import java.awt.Component;
import java.awt.GridLayout;
import java.nio.file.Path;

/** Import from a file: detect the format, confirm options, run in the background and report what happened. */
public final class FileImportFlow {
    private FileImportFlow() {}

    public static void run(Component parent, UiContext ctx, Runnable projectSwitched) {
        JFileChooser fc = new JFileChooser();
        fc.setDialogTitle("Import into " + io.attacksurfacemapper.Product.NAME + " (HAR, Burp XML, OpenAPI, sitemap.xml, URL list, CSV, " + io.attacksurfacemapper.Product.NAME + " bundle)");
        if (fc.showOpenDialog(parent) != JFileChooser.APPROVE_OPTION) return;
        Path file = fc.getSelectedFile().toPath();
        FileImporters.Format f;
        try {
            f = FileImporters.detect(file);
        } catch (Exception e) {
            JOptionPane.showMessageDialog(parent, "Cannot read the file: " + e.getMessage());
            return;
        }
        if (f == null) {
            JOptionPane.showMessageDialog(parent, "Unrecognised file. Supported: HAR, Burp \"Save items\" XML, OpenAPI/Swagger (JSON/YAML), "
                    + "sitemap.xml, URL list (.txt), CSV with a url column, " + io.attacksurfacemapper.Product.NAME + " JSON or bundle.");
            return;
        }
        if (f == FileImporters.Format.MAPPER) {
            String name = JOptionPane.showInputDialog(parent, "Exports from " + io.attacksurfacemapper.Product.NAME + " are imported into a NEW project.\nProject name:",
                    file.getFileName().toString().replaceAll("\\.(zip|json|attack-surface-mapper)$", "") + " (imported)");
            if (name == null) return;
            ctx.background(parent, "Import", () -> MapperImport.intoNewProject(ctx.app, MapperImport.readDocument(file), name), info -> {
                projectSwitched.run();
                JOptionPane.showMessageDialog(parent, "Imported into new project \"" + info.name() + "\".");
            });
            return;
        }
        JCheckBox scope = new JCheckBox("Only items in " + io.attacksurfacemapper.Product.NAME + "'s capture scope", true);
        JTextField base = new JTextField("https://", 28);
        JPanel p = new JPanel(new GridLayout(0, 1, 4, 4));
        p.add(new JLabel("Detected: " + f.name().replace('_', ' ') + " — " + file.getFileName()));
        p.add(scope);
        if (f == FileImporters.Format.OPENAPI) {
            p.add(new JLabel("Base URL for relative servers (used only if the document has none):"));
            p.add(base);
        }
        p.add(new JLabel("Nothing referenced by the file is fetched from the network."));
        if (JOptionPane.showConfirmDialog(parent, p, "Import file", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) != JOptionPane.OK_OPTION) return;
        RecordImporter imp = ctx.app.newImporter(scope.isSelected());
        int maxBody = ctx.app.captureSettings().maxBodyBytes();
        String baseUrl = base.getText().strip().length() > "https://".length() ? base.getText().strip() : null;
        ctx.background(parent, "Import", () -> switch (f) {
            case HAR -> FileImporters.har(file, imp, maxBody, () -> false);
            case BURP_XML -> FileImporters.burpXml(file, imp, maxBody, () -> false);
            case SITEMAP_XML -> FileImporters.sitemap(file, imp);
            case URL_LIST -> FileImporters.urlList(file, imp);
            case CSV -> FileImporters.csv(file, imp);
            case OPENAPI -> FileImporters.openApi(file, baseUrl, imp);
            case MAPPER -> throw new IllegalStateException();
        }, (ImportResult r) -> {
            ctx.refresher.flushNow();
            JOptionPane.showMessageDialog(parent, r.summary() + (r.warnings.isEmpty() ? "" : "\n\n" + String.join("\n", r.warnings.subList(0,
                    Math.min(10, r.warnings.size())))));
        });
    }
}
