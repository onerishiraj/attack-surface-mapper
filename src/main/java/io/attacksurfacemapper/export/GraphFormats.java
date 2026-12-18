package io.attacksurfacemapper.export;

import io.attacksurfacemapper.domain.Redaction;
import io.attacksurfacemapper.layout.Scene;
import io.attacksurfacemapper.ui.Theme;
import io.attacksurfacemapper.ui.graph.GraphCanvas;

import javax.imageio.ImageIO;
import java.awt.Graphics2D;
import java.awt.geom.Rectangle2D;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.Locale;
import java.util.zip.Deflater;

/**
 * Graph-shaped exports of the scene the operator is looking at: GraphML, DOT, Mermaid, SVG, PNG and PDF. Node ids
 * in text formats are synthetic (n1, n2, …) so no untrusted value is ever used as an identifier.
 */
public final class GraphFormats {
    public static final int MAX_IMAGE_SIDE = 8000;

    private GraphFormats() {}

    static String label(Scene.Node n, boolean redact) {
        String l = (n.method != null && n.kind == Scene.NodeKind.ENDPOINT ? n.method + " " : "") + (n.label == null ? "" : n.label);
        return redact ? Redaction.text(l) : l;
    }

    private static Map<String, String> ids(Scene s) {
        Map<String, String> m = new HashMap<>();
        int i = 1;
        for (Scene.Node n : s.nodes) m.put(n.id, "n" + i++);
        return m;
    }

    public static String graphml(Scene s, boolean redact) {
        Map<String, String> id = ids(s);
        StringBuilder b = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        b.append("<graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\">\n");
        b.append("  <key id=\"label\" for=\"node\" attr.name=\"label\" attr.type=\"string\"/>\n");
        b.append("  <key id=\"kind\" for=\"node\" attr.name=\"kind\" attr.type=\"string\"/>\n");
        b.append("  <key id=\"method\" for=\"node\" attr.name=\"method\" attr.type=\"string\"/>\n");
        b.append("  <key id=\"status\" for=\"node\" attr.name=\"status\" attr.type=\"int\"/>\n");
        b.append("  <key id=\"x\" for=\"node\" attr.name=\"x\" attr.type=\"double\"/>\n");
        b.append("  <key id=\"y\" for=\"node\" attr.name=\"y\" attr.type=\"double\"/>\n");
        b.append("  <key id=\"type\" for=\"edge\" attr.name=\"type\" attr.type=\"string\"/>\n");
        b.append("  <key id=\"elabel\" for=\"edge\" attr.name=\"label\" attr.type=\"string\"/>\n");
        b.append("  <graph id=\"G\" edgedefault=\"directed\">\n");
        for (Scene.Node n : s.nodes) {
            b.append("    <node id=\"").append(id.get(n.id)).append("\">");
            data(b, "label", label(n, redact));
            data(b, "kind", n.kind.name().toLowerCase(Locale.ROOT));
            if (n.method != null) data(b, "method", n.method);
            if (n.status != null) data(b, "status", String.valueOf(n.status));
            data(b, "x", String.valueOf(n.x));
            data(b, "y", String.valueOf(n.y));
            b.append("</node>\n");
        }
        int i = 1;
        for (Scene.Edge e : s.edges) {
            if (!id.containsKey(e.from) || !id.containsKey(e.to)) continue;
            b.append("    <edge id=\"e").append(i++).append("\" source=\"").append(id.get(e.from)).append("\" target=\"").append(id.get(e.to)).append("\">");
            data(b, "type", e.type);
            if (e.label != null) data(b, "elabel", redact ? Redaction.text(e.label) : e.label);
            b.append("</edge>\n");
        }
        return b.append("  </graph>\n</graphml>\n").toString();
    }

    private static void data(StringBuilder b, String key, String v) {
        b.append("<data key=\"").append(key).append("\">").append(Esc.xml(v)).append("</data>");
    }

    public static String dot(Scene s, boolean redact) {
        Map<String, String> id = ids(s);
        StringBuilder b = new StringBuilder("digraph attack-surface-mapper {\n  rankdir=LR;\n  node [shape=box, style=rounded, fontname=\"Helvetica\"];\n");
        for (Scene.Node n : s.nodes) b.append("  ").append(id.get(n.id)).append(" [label=").append(Esc.dot(label(n, redact))).append("];\n");
        for (Scene.Edge e : s.edges) {
            if (!id.containsKey(e.from) || !id.containsKey(e.to)) continue;
            b.append("  ").append(id.get(e.from)).append(" -> ").append(id.get(e.to)).append(" [label=").append(Esc.dot(e.type.equals("TREE") ? "" : e.type.toLowerCase(Locale.ROOT)));
            if (e.style == Scene.EdgeStyle.DASHED || e.style == Scene.EdgeStyle.DOTTED) b.append(", style=dashed");
            if (!e.directed) b.append(", dir=none");
            b.append("];\n");
        }
        return b.append("}\n").toString();
    }

    public static String mermaid(Scene s, boolean redact) {
        Map<String, String> id = ids(s);
        StringBuilder b = new StringBuilder("flowchart LR\n");
        for (Scene.Node n : s.nodes) b.append("  ").append(id.get(n.id)).append('[').append(Esc.mermaid(label(n, redact))).append("]\n");
        for (Scene.Edge e : s.edges) {
            if (!id.containsKey(e.from) || !id.containsKey(e.to)) continue;
            String arrow = e.style == Scene.EdgeStyle.DASHED || e.style == Scene.EdgeStyle.DOTTED ? " -.-> " : e.directed ? " --> " : " --- ";
            b.append("  ").append(id.get(e.from)).append(arrow);
            if (!e.type.equals("TREE")) b.append('|').append(Esc.mermaid(e.type.toLowerCase(Locale.ROOT))).append('|');
            b.append(id.get(e.to)).append('\n');
        }
        return b.toString();
    }

    // ------------------------------------------------------------------ SVG

    public static String svg(Scene s, Theme t, boolean redact) {
        Rectangle2D bb = s.bounds();
        double pad = 40;
        double w = Math.max(200, bb.getWidth() + 2 * pad), h = Math.max(120, bb.getHeight() + 2 * pad);
        double ox = pad - bb.getX(), oy = pad - bb.getY();
        StringBuilder b = new StringBuilder();
        b.append("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"").append(fmt(w)).append("\" height=\"").append(fmt(h))
                .append("\" viewBox=\"0 0 ").append(fmt(w)).append(' ').append(fmt(h)).append("\" font-family=\"Helvetica, Arial, sans-serif\" font-size=\"12\">\n");
        b.append("<rect width=\"100%\" height=\"100%\" fill=\"").append(hex(t.canvas.getRGB())).append("\"/>\n");
        for (Scene.Region r : s.regions) {
            b.append("<rect x=\"").append(fmt(r.x + ox)).append("\" y=\"").append(fmt(r.y + oy)).append("\" width=\"").append(fmt(r.w))
                    .append("\" height=\"").append(fmt(r.h)).append("\" rx=\"10\" fill=\"").append(hex(r.color)).append("\" fill-opacity=\"0.08\" stroke=\"")
                    .append(hex(r.color)).append("\"").append(r.dashed ? " stroke-dasharray=\"6 4\"" : "").append("/>\n");
            b.append("<text x=\"").append(fmt(r.x + ox + 10)).append("\" y=\"").append(fmt(r.y + oy + 18)).append("\" fill=\"").append(hex(r.color))
                    .append("\" font-weight=\"bold\">").append(Esc.xml(redact ? Redaction.text(r.label) : r.label)).append("</text>\n");
        }
        Map<String, Scene.Node> idx = new HashMap<>();
        s.nodes.forEach(n -> idx.put(n.id, n));
        for (Scene.Edge e : s.edges) {
            Scene.Node a = idx.get(e.from), c = idx.get(e.to);
            if (a == null || c == null) continue;
            double x1 = a.x + a.w + ox, y1 = a.y + a.h / 2 + oy, x2 = c.x + ox, y2 = c.y + c.h / 2 + oy;
            double mx = (x1 + x2) / 2;
            String color = e.color >= 0 ? hex(e.color) : e.type.equals("TREE") ? hex(t.line.getRGB()) : hex(t.edgeType(e.type).getRGB());
            b.append("<path d=\"M").append(fmt(x1)).append(',').append(fmt(y1)).append(" C").append(fmt(mx)).append(',').append(fmt(y1)).append(' ')
                    .append(fmt(mx)).append(',').append(fmt(y2)).append(' ').append(fmt(x2)).append(',').append(fmt(y2))
                    .append("\" fill=\"none\" stroke=\"").append(color).append("\" stroke-width=\"1.3\"")
                    .append(e.style == Scene.EdgeStyle.DASHED ? " stroke-dasharray=\"5 4\"" : e.style == Scene.EdgeStyle.DOTTED ? " stroke-dasharray=\"2 3\"" : "")
                    .append("/>\n");
        }
        for (Scene.Node n : s.nodes) {
            double x = n.x + ox, y = n.y + oy;
            String fill = n.fill >= 0 ? hex(n.fill) : hex(t.raised.getRGB());
            b.append("<g><rect x=\"").append(fmt(x)).append("\" y=\"").append(fmt(y)).append("\" width=\"").append(fmt(n.w)).append("\" height=\"")
                    .append(fmt(n.h)).append("\" rx=\"5\" fill=\"").append(fill).append("\" stroke=\"").append(hex(t.line.getRGB())).append("\"")
                    .append(n.dashedOutline ? " stroke-dasharray=\"4 3\"" : "").append("/>");
            double tx = x + 10;
            if (n.method != null && n.kind == Scene.NodeKind.ENDPOINT) {
                b.append("<text x=\"").append(fmt(tx)).append("\" y=\"").append(fmt(y + n.h / 2 + 4)).append("\" font-weight=\"bold\" fill=\"")
                        .append(hex(t.method(n.method).getRGB())).append("\">").append(Esc.xml(n.method)).append("</text>");
                tx += n.method.length() * 8 + 6;
            }
            String text = n.label == null ? "" : redact ? Redaction.text(n.label) : n.label;
            b.append("<text x=\"").append(fmt(tx)).append("\" y=\"").append(fmt(y + n.h / 2 + 4)).append("\" fill=\"").append(hex(t.ink.getRGB())).append("\"")
                    .append(n.kind == Scene.NodeKind.ORIGIN ? " font-weight=\"bold\"" : "").append(">").append(Esc.xml(text)).append("</text>");
            if (n.badge != null) {
                b.append("<text x=\"").append(fmt(x + n.w - 8)).append("\" y=\"").append(fmt(y + n.h / 2 + 4)).append("\" text-anchor=\"end\" font-size=\"10\" fill=\"")
                        .append(hex(t.muted.getRGB())).append("\">").append(Esc.xml(n.badge)).append("</text>");
            }
            b.append("</g>\n");
        }
        return b.append("</svg>\n").toString();
    }

    private static String fmt(double d) {
        return String.format(Locale.ROOT, "%.1f", d);
    }

    private static String hex(int rgb) {
        return String.format(Locale.ROOT, "#%06x", rgb & 0xFFFFFF);
    }

    // ------------------------------------------------------------------ PNG / PDF

    /** Renders the scene at up to 1:1 scale, capped at {@link #MAX_IMAGE_SIDE} pixels per side. */
    public static BufferedImage image(Scene s, Theme t) {
        Rectangle2D bb = s.bounds();
        double scale = bb.isEmpty() ? 1 : Math.min(1.0, (MAX_IMAGE_SIDE - 80) / Math.max(bb.getWidth(), bb.getHeight()));
        int w = (int) Math.max(400, Math.ceil(bb.getWidth() * scale) + 80), h = (int) Math.max(240, Math.ceil(bb.getHeight() * scale) + 80);
        w = Math.min(w, MAX_IMAGE_SIDE);
        h = Math.min(h, MAX_IMAGE_SIDE);
        GraphCanvas c = new GraphCanvas(t);
        c.setSize(w, h);
        c.setShowMinimap(false);
        c.setShowLegend(false);
        c.setScene(s, false);
        c.fit();
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        c.paintScene(g, w, h, false);
        g.dispose();
        return img;
    }

    public static void png(Scene s, Theme t, OutputStream out) throws IOException {
        ImageIO.write(image(s, t), "png", out);
    }

    /** Single-page PDF holding the rendered map as an image plus a title line. Not text-searchable. */
    public static void pdf(Scene s, Theme t, String title, OutputStream out) throws IOException {
        BufferedImage img = image(s, t);
        int w = img.getWidth(), h = img.getHeight();
        byte[] rgb = new byte[w * h * 3];
        int k = 0;
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) {
                int p = img.getRGB(x, y);
                rgb[k++] = (byte) (p >> 16);
                rgb[k++] = (byte) (p >> 8);
                rgb[k++] = (byte) p;
            }
        }
        byte[] data = deflate(rgb);
        double pageW = 842, pageH = 595; // A4 landscape, points
        double margin = 28, titleH = 22;
        double sc = Math.min((pageW - 2 * margin) / w, (pageH - 2 * margin - titleH) / h);
        double iw = w * sc, ih = h * sc;
        String safeTitle = pdfText(title);
        String content = "BT /F1 12 Tf " + fmt(margin) + " " + fmt(pageH - margin - 12) + " Td (" + safeTitle + ") Tj ET\n"
                + "q " + fmt(iw) + " 0 0 " + fmt(ih) + " " + fmt(margin) + " " + fmt(pageH - margin - titleH - ih) + " cm /Im0 Do Q\n";
        ByteArrayOutputStream pdf = new ByteArrayOutputStream();
        java.util.List<Integer> offsets = new java.util.ArrayList<>();
        write(pdf, "%PDF-1.4\n%âãÏÓ\n");
        offsets.add(pdf.size());
        write(pdf, "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n");
        offsets.add(pdf.size());
        write(pdf, "2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n");
        offsets.add(pdf.size());
        write(pdf, "3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 " + fmt(pageW) + " " + fmt(pageH) + "] /Resources << /Font << /F1 4 0 R >> "
                + "/XObject << /Im0 5 0 R >> >> /Contents 6 0 R >> endobj\n");
        offsets.add(pdf.size());
        write(pdf, "4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n");
        offsets.add(pdf.size());
        write(pdf, "5 0 obj << /Type /XObject /Subtype /Image /Width " + w + " /Height " + h + " /ColorSpace /DeviceRGB /BitsPerComponent 8 "
                + "/Filter /FlateDecode /Length " + data.length + " >>\nstream\n");
        pdf.write(data);
        write(pdf, "\nendstream endobj\n");
        offsets.add(pdf.size());
        byte[] c = content.getBytes(StandardCharsets.ISO_8859_1);
        write(pdf, "6 0 obj << /Length " + c.length + " >>\nstream\n");
        pdf.write(c);
        write(pdf, "\nendstream endobj\n");
        int xref = pdf.size();
        StringBuilder x = new StringBuilder("xref\n0 7\n0000000000 65535 f \n");
        for (int off : offsets) x.append(String.format(Locale.ROOT, "%010d 00000 n \n", off));
        x.append("trailer << /Size 7 /Root 1 0 R >>\nstartxref\n").append(xref).append("\n%%EOF\n");
        write(pdf, x.toString());
        out.write(pdf.toByteArray());
    }

    /** PDF string literal limited to printable ASCII (Helvetica WinAnsi); other characters become '?'. */
    static String pdfText(String s) {
        StringBuilder b = new StringBuilder();
        for (char ch : (s == null ? "" : s).toCharArray()) {
            if (ch == '(' || ch == ')' || ch == '\\') b.append('\\').append(ch);
            else if (ch >= 0x20 && ch < 0x7f) b.append(ch);
            else b.append('?');
        }
        return b.toString();
    }

    private static void write(ByteArrayOutputStream o, String s) {
        o.writeBytes(s.getBytes(StandardCharsets.ISO_8859_1));
    }

    private static byte[] deflate(byte[] in) {
        Deflater d = new Deflater(Deflater.BEST_SPEED);
        d.setInput(in);
        d.finish();
        ByteArrayOutputStream o = new ByteArrayOutputStream(in.length / 4 + 64);
        byte[] buf = new byte[65536];
        while (!d.finished()) o.write(buf, 0, d.deflate(buf));
        d.end();
        return o.toByteArray();
    }
}
