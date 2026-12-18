package io.attacksurfacemapper.ui;

import javax.imageio.ImageIO;
import javax.swing.JComponent;
import javax.swing.SwingUtilities;
import java.awt.Container;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.nio.file.Files;
import java.nio.file.Path;

/** Renders a component offscreen (works headless) so UI states can be reviewed as images. */
public final class UiPreview {
    private UiPreview() {}

    public static void layout(JComponent c, int w, int h) throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            c.setSize(w, h);
            validateTree(c);
        });
    }

    private static void validateTree(Container c) {
        // JTable installs its header in addNotify, which never runs offscreen; install it so previews show headers.
        if (c instanceof javax.swing.JTable t && t.getParent() instanceof javax.swing.JViewport vp
                && vp.getParent() instanceof javax.swing.JScrollPane sp && (sp.getColumnHeader() == null || sp.getColumnHeader().getView() == null)) {
            sp.setColumnHeaderView(t.getTableHeader());
            sp.doLayout();
        }
        c.doLayout();
        for (var child : c.getComponents()) if (child instanceof Container cc) validateTree(cc);
    }

    public static Path render(JComponent c, int w, int h, String name) throws Exception {
        layout(c, w, h);
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        SwingUtilities.invokeAndWait(() -> {
            Graphics2D g = img.createGraphics();
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            c.printAll(g);
            g.dispose();
        });
        Path dir = Path.of("build", "ui-preview");
        Files.createDirectories(dir);
        Path out = dir.resolve(name + ".png");
        ImageIO.write(img, "png", out.toFile());
        return out;
    }

    public static void flushEdt() throws Exception {
        SwingUtilities.invokeAndWait(() -> {});
    }
}
