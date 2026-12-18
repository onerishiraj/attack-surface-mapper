package io.attacksurfacemapper.ui.graph;

import io.attacksurfacemapper.layout.Scene;

import java.awt.BasicStroke;
import java.awt.Color;

/**
 * Colours and strokes reused across repaints, so painting a large graph does not allocate them per frame.
 * Both are immutable, and each cache slot holds one complete entry that is checked before use, so the caches are safe
 * to share between threads (exports paint off the Swing thread). A cache hit allocates nothing.
 */
final class PaintCache {
    private static final int SLOTS = 512; // power of two
    private static final Color[] COLORS = new Color[SLOTS];
    private static final StrokeEntry[] STROKES = new StrokeEntry[SLOTS];

    private PaintCache() {}

    /** The colour with exactly this ARGB value (alpha included). */
    static Color argb(int argb) {
        int i = mix(argb) & (SLOTS - 1);
        Color c = COLORS[i];
        if (c != null && c.getRGB() == argb) return c;
        c = new Color(argb, true);
        COLORS[i] = c;
        return c;
    }

    /** Same as {@code new Color(rgb)}: fully opaque, alpha bits ignored. */
    static Color opaque(int rgb) { return argb(0xFF000000 | rgb); }

    /** Same as {@code Theme.alpha(c, a)}. */
    static Color alpha(Color c, int a) { return argb(((a & 0xFF) << 24) | (c.getRGB() & 0xFFFFFF)); }

    private static final int PLAIN = 0, DASHED_OUTLINE = 1, EDGE_DASHED = 2, EDGE_DOTTED = 3, EDGE_SOLID = 4;

    /** Same as {@code new BasicStroke(w)}. */
    static BasicStroke plain(float w) { return stroke(PLAIN, w, w); }

    /** Dashed outline stroke of width {@code w}. */
    static BasicStroke dashed(float w) { return stroke(DASHED_OUTLINE, w, w); }

    /** Edge stroke: drawn width {@code sw}, nominal width {@code w} (dash lengths scale with sw / w). */
    static BasicStroke edge(Scene.EdgeStyle style, float sw, float w) {
        return stroke(switch (style) {
            case DASHED -> EDGE_DASHED;
            case DOTTED -> EDGE_DOTTED;
            default -> EDGE_SOLID;
        }, sw, w);
    }

    private record StrokeEntry(int kind, float sw, float w, BasicStroke stroke) {}

    private static BasicStroke stroke(int kind, float sw, float w) {
        int i = mix(kind * 31 + Float.floatToIntBits(sw) * 17 + Float.floatToIntBits(w)) & (SLOTS - 1);
        StrokeEntry e = STROKES[i];
        if (e != null && e.kind == kind && Float.compare(e.sw, sw) == 0 && Float.compare(e.w, w) == 0) return e.stroke;
        BasicStroke s = make(kind, sw, w);
        STROKES[i] = new StrokeEntry(kind, sw, w, s);
        return s;
    }

    private static BasicStroke make(int kind, float sw, float w) {
        return switch (kind) {
            case DASHED_OUTLINE -> new BasicStroke(w, BasicStroke.CAP_BUTT, BasicStroke.JOIN_ROUND, 10, new float[]{6, 4}, 0);
            case EDGE_DASHED -> new BasicStroke(sw, BasicStroke.CAP_BUTT, BasicStroke.JOIN_ROUND, 10, new float[]{6 * sw / w, 4 * sw / w}, 0);
            case EDGE_DOTTED -> new BasicStroke(sw, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND, 10, new float[]{1.5f, 4 * sw / w}, 0);
            case EDGE_SOLID -> new BasicStroke(sw, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND);
            default -> new BasicStroke(w);
        };
    }

    private static int mix(int x) {
        x ^= x >>> 16;
        x *= 0x7feb352d;
        x ^= x >>> 15;
        return x;
    }
}
