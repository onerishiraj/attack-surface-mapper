package io.attacksurfacemapper.ui.graph;

import io.attacksurfacemapper.layout.Scene;
import io.attacksurfacemapper.ui.Theme;
import org.junit.jupiter.api.Test;

import java.awt.BasicStroke;
import java.awt.Color;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

/** Cached colours and strokes are reused, and equal what the canvas used to allocate per paint. */
class PaintCacheTest {
    @Test
    void coloursAreReusedAndExact() {
        assertSame(PaintCache.opaque(0x3366CC), PaintCache.opaque(0x3366CC));
        assertEquals(new Color(0x3366CC), PaintCache.opaque(0x3366CC));
        assertEquals(new Color(0x3366CC), PaintCache.opaque(0x553366CC), "alpha bits ignored, like new Color(int)");
        Color base = new Color(10, 20, 30);
        assertEquals(Theme.alpha(base, 90), PaintCache.alpha(base, 90));
        assertSame(PaintCache.alpha(base, 90), PaintCache.alpha(base, 90));
        assertEquals(new Color(0x80112233, true), PaintCache.argb(0x80112233));
    }

    @Test
    void strokesAreReusedAndExact() {
        assertSame(PaintCache.plain(1.4f), PaintCache.plain(1.4f));
        assertEquals(new BasicStroke(1.4f), PaintCache.plain(1.4f));
        BasicStroke d = PaintCache.edge(Scene.EdgeStyle.DASHED, 3f, 1.5f);
        assertSame(d, PaintCache.edge(Scene.EdgeStyle.DASHED, 3f, 1.5f));
        assertEquals(new BasicStroke(3f, BasicStroke.CAP_BUTT, BasicStroke.JOIN_ROUND, 10, new float[]{6f, 4f}, 0), PaintCache.dashed(3f));
        assertEquals(new BasicStroke(3f, BasicStroke.CAP_BUTT, BasicStroke.JOIN_ROUND, 10, new float[]{12f, 8f}, 0), d);
        assertArrayEquals(new float[]{1.5f, 8f}, PaintCache.edge(Scene.EdgeStyle.DOTTED, 3f, 1.5f).getDashArray());
        assertEquals(BasicStroke.CAP_ROUND, PaintCache.edge(Scene.EdgeStyle.SOLID, 3f, 1.5f).getEndCap());
        assertEquals(BasicStroke.CAP_ROUND, PaintCache.edge(Scene.EdgeStyle.TREE, 3f, 1.5f).getEndCap());
        // many different keys: each lookup returns the stroke for its own key, never a colliding neighbour
        for (int i = 0; i < 2000; i++) {
            float w = 0.5f + i / 100f;
            assertEquals(w, PaintCache.plain(w).getLineWidth());
            assertEquals(w, PaintCache.dashed(w).getLineWidth());
            assertEquals(null, PaintCache.plain(w).getDashArray());
        }
    }
}
