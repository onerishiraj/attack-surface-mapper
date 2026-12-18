package io.attacksurfacemapper.ui;

import java.awt.Color;
import java.awt.Font;
import java.util.Map;

/**
 * Colour tokens mirrored from docs/design/tokens.css (OpenPencil io.attacksurfacemapper.Product.NAME collection). Methods and states always
 * also carry text; colour is never the only signal.
 */
public final class Theme {
    public enum Mode { DARK, LIGHT, HIGH_CONTRAST }

    public final Mode mode;
    public final Color app, panel, raised, canvas, line, ink, muted, accent, select, heuristic, grid;
    public final Font font, small, bold, mono;

    private static final Map<String, Color> METHODS = Map.of("GET", hex(0x3D8BFD), "POST", hex(0x2EB67D), "PUT", hex(0xD9A400),
            "PATCH", hex(0xB07CFF), "DELETE", hex(0xE5534B), "HEAD", hex(0x7A7D83), "OPTIONS", hex(0x7A7D83));

    private Theme(Mode mode, Font base, Font mono) {
        this.mode = mode;
        switch (mode) {
            case LIGHT -> {
                app = hex(0xF3F4F6); panel = hex(0xFFFFFF); raised = hex(0xECEEF1); canvas = hex(0xFAFAFB);
                line = hex(0xD5D8DD); ink = hex(0x1F2328); muted = hex(0x5F6670); select = hex(0x2F65CA); heuristic = hex(0x7A7F87);
                grid = hex(0xEEF0F3);
            }
            case HIGH_CONTRAST -> {
                app = hex(0x000000); panel = hex(0x000000); raised = hex(0x111111); canvas = hex(0x000000);
                line = hex(0xFFFFFF); ink = hex(0xFFFFFF); muted = hex(0xE6E6E6); select = hex(0xFFD400); heuristic = hex(0xFFFFFF);
                grid = hex(0x222222);
            }
            default -> {
                app = hex(0x1E1F22); panel = hex(0x2B2D30); raised = hex(0x34363B); canvas = hex(0x191A1D);
                line = hex(0x3C3F44); ink = hex(0xDFE1E5); muted = hex(0x9DA0A6); select = hex(0x2F65CA); heuristic = hex(0x8C8F96);
                grid = hex(0x222326);
            }
        }
        accent = hex(0xFF6633);
        float size = base.getSize2D();
        this.font = base;
        this.small = base.deriveFont(Math.max(9f, size - 2f));
        this.bold = base.deriveFont(Font.BOLD);
        this.mono = mono;
    }

    public static Theme of(Mode mode, Font base, Font mono) {
        return new Theme(mode, base == null ? new Font(Font.SANS_SERIF, Font.PLAIN, 12) : base,
                mono == null ? new Font(Font.MONOSPACED, Font.PLAIN, 12) : mono);
    }

    public Color method(String m) {
        Color c = METHODS.get(m);
        return c == null ? hex(0x7A7D83) : c;
    }

    /** Status class colour. null status = no response observed (not an error). */
    public Color status(Integer s) {
        if (s == null || s < 0) return hex(0x7A7D83);
        if (s < 300) return hex(0x2EB67D);
        if (s < 400) return hex(0x3D8BFD);
        if (s < 500) return hex(0xD9A400);
        return hex(0xE5534B);
    }

    public Color edge() {
        return mode == Mode.LIGHT ? hex(0x9AA0A8) : mode == Mode.HIGH_CONTRAST ? Color.WHITE : hex(0x5A5E66);
    }

    public Color redirect() {
        return hex(0xB07CFF);
    }

    /** Colour per relationship type; style (solid/dashed/dotted) carries meaning as well, never colour alone. */
    public Color edgeType(String type) {
        if (mode == Mode.HIGH_CONTRAST) return "TREE".equals(type) ? muted : ink;
        return switch (type) {
            case "TREE" -> edge();
            case "LINKS" -> hex(0x3D8BFD);
            case "REDIRECTS" -> hex(0xB07CFF);
            case "WORKFLOW" -> accent;
            case "REFERER", "TEMPORAL" -> heuristic;
            case "MANUAL" -> hex(0x2EB6A8);
            case "SHARED_SCHEMA" -> hex(0x9C7CFF);
            case "DECLARED" -> hex(0x7A7D83);
            default -> edge();
        };
    }

    public Color textOn(Color bg) {
        double l = (0.299 * bg.getRed() + 0.587 * bg.getGreen() + 0.114 * bg.getBlue()) / 255;
        return l > 0.6 ? Color.BLACK : Color.WHITE;
    }

    public static Color hex(int rgb) {
        return new Color(rgb);
    }

    public static Color alpha(Color c, int a) {
        return new Color(c.getRed(), c.getGreen(), c.getBlue(), a);
    }

    public static Color mix(Color a, Color b, double t) {
        return new Color((int) (a.getRed() * (1 - t) + b.getRed() * t), (int) (a.getGreen() * (1 - t) + b.getGreen() * t),
                (int) (a.getBlue() * (1 - t) + b.getBlue() * t));
    }
}
