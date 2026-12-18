package io.attacksurfacemapper.ui;

import javax.swing.JDialog;
import javax.swing.WindowConstants;
import java.awt.GraphicsConfiguration;
import java.awt.GraphicsDevice;
import java.awt.GraphicsEnvironment;
import java.awt.Rectangle;
import java.awt.Window;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.util.Locale;

/**
 * Pop-out window hosting its own {@link Workspace} over the shared model: a resizable, modeless dialog owned by Burp's
 * main window, so Burp manages its stacking and it follows Burp across monitors and minimising. It can still be moved
 * to any screen and made full screen. Geometry is remembered and validated against the screens currently attached,
 * so a disconnected monitor never strands it.
 */
public final class DetachedWindow extends JDialog {
    private final Workspace workspace;
    private final String prefKey;
    private final UiContext ctx;
    private Rectangle beforeFullscreen;
    private GraphicsDevice fullscreenDevice;

    DetachedWindow(UiContext ctx, int index, java.util.function.Function<Workspace.Host, Workspace> factory, Workspace.Host host,
                   Window owner) {
        super(ctx.host.ownerFrame() != null ? ctx.host.ownerFrame() : owner,
                io.attacksurfacemapper.Product.NAME + " — " + (ctx.app.current() == null ? "map" : ctx.app.current().name()) + (index > 1 ? " (" + index + ")" : ""),
                ModalityType.MODELESS);
        setResizable(true);
        this.ctx = ctx;
        this.prefKey = "window." + index;
        this.workspace = factory.apply(host);
        setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        setContentPane(workspace);
        getRootPane().putClientProperty("Window.documentModified", Boolean.FALSE);
        Ui.bindKey(workspace, "ESCAPE", "leave-fullscreen", () -> {
            if (isFullscreen()) toggleFullscreen();
        });
        restoreGeometry(owner);
        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                saveGeometry();
            }
        });
    }

    public Workspace workspace() { return workspace; }

    public boolean isFullscreen() { return fullscreenDevice != null || beforeFullscreen != null; }

    /** Uses exclusive full screen where supported, otherwise an undecorated maximised window on the current screen. */
    public void toggleFullscreen() {
        GraphicsConfiguration gc = getGraphicsConfiguration();
        if (!isFullscreen()) {
            beforeFullscreen = getBounds();
            dispose(false);
            setUndecorated(true);
            setBounds(gc.getBounds());
            setVisible(true);
            toFront();
        } else {
            Rectangle r = beforeFullscreen;
            beforeFullscreen = null;
            fullscreenDevice = null;
            dispose(false);
            setUndecorated(false);
            setBounds(r);
            setVisible(true);
        }
        workspace.requestFocusInWindow();
    }

    /** Hides the native peer so decoration can change, without disposing the workspace. */
    private void dispose(boolean unused) {
        super.dispose();
    }

    void saveGeometry() {
        Rectangle r = isFullscreen() && beforeFullscreen != null ? beforeFullscreen : getBounds();
        ctx.app.prefs().put(prefKey, String.format(Locale.ROOT, "%d,%d,%d,%d", r.x, r.y, r.width, r.height));
    }

    private void restoreGeometry(Window owner) {
        String g = ctx.app.prefs().get(prefKey);
        Rectangle r = null;
        if (g != null) {
            try {
                String[] p = g.split(",");
                r = new Rectangle(Integer.parseInt(p[0]), Integer.parseInt(p[1]), Integer.parseInt(p[2]), Integer.parseInt(p[3]));
                // older versions stored a fifth "maximised" field; dialogs have no maximised state, so it is ignored
            } catch (RuntimeException e) {
                r = null;
            }
        }
        if (r != null && visibleOnSomeScreen(r) && r.width >= 400 && r.height >= 300) {
            setBounds(r);
        } else {
            setSize(1280, 820);
            setLocationRelativeTo(owner);
        }
    }

    static boolean visibleOnSomeScreen(Rectangle r) {
        if (GraphicsEnvironment.isHeadless()) return false;
        for (GraphicsDevice d : GraphicsEnvironment.getLocalGraphicsEnvironment().getScreenDevices()) {
            Rectangle b = d.getDefaultConfiguration().getBounds();
            Rectangle i = b.intersection(r);
            if (!i.isEmpty() && i.width >= 120 && i.height >= 80) return true;
        }
        return false;
    }

    void close() {
        saveGeometry();
        workspace.dispose();
        super.dispose();
    }
}
