package io.surfaceatlas.export;

/** Escaping for every text format Surface Atlas – Attack Surface Mapper writes. Untrusted values (paths, labels, notes) always pass through here. */
public final class Esc {
    private Esc() {}

    /** Removes characters that are illegal in XML 1.0 (and therefore in SVG, GraphML and HTML). */
    public static String xmlChars(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
                b.append(c).append(s.charAt(++i));
            } else if (c == 0x9 || c == 0xA || c == 0xD || (c >= 0x20 && c <= 0xD7FF) || (c >= 0xE000 && c <= 0xFFFD)) {
                if (!Character.isSurrogate(c)) b.append(c);
            }
        }
        return b.toString();
    }

    /** Text and attribute content for XML/HTML/SVG. */
    public static String xml(String s) {
        String t = xmlChars(s);
        StringBuilder b = new StringBuilder(t.length() + 16);
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            switch (c) {
                case '<' -> b.append("&lt;");
                case '>' -> b.append("&gt;");
                case '&' -> b.append("&amp;");
                case '"' -> b.append("&quot;");
                case '\'' -> b.append("&#39;");
                case '\n' -> b.append("&#10;");
                case '\r' -> b.append("&#13;");
                case '\t' -> b.append("&#9;");
                default -> b.append(c);
            }
        }
        return b.toString();
    }

    /** RFC 4180 cell with spreadsheet formula-injection guard. */
    public static String csv(Object o) {
        String s = o == null ? "" : String.valueOf(o);
        if (!s.isEmpty() && "=+-@\t\r".indexOf(s.charAt(0)) >= 0) s = "'" + s;
        if (s.indexOf(',') >= 0 || s.indexOf('"') >= 0 || s.indexOf('\n') >= 0 || s.indexOf('\r') >= 0 || s.startsWith("'")) {
            return "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }

    /** Graphviz DOT quoted string. */
    public static String dot(String s) {
        String t = s == null ? "" : s;
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c == '\n' || c == '\r') b.append("\\n");
            else if (c >= 0x20) b.append(c);
        }
        return b.append('"').toString();
    }

    /** Mermaid label: quoted, with every character that Mermaid or its HTML rendering could interpret entity-encoded. */
    public static String mermaid(String s) {
        String t = s == null ? "" : s;
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if (Character.isLetterOrDigit(c) || c == ' ' || c == '/' || c == '.' || c == '_' || c == '-' || c == ':' || c == '·') b.append(c);
            else if (c >= 0x20) b.append("#").append((int) c).append(';');
        }
        return b.append('"').toString();
    }

    /** JSON embedded inside an HTML script element: no sequence can close the element or start a comment. */
    public static String jsonForScript(String json) {
        StringBuilder b = new StringBuilder(json.length() + 64);
        for (int i = 0; i < json.length(); i++) {
            char c = json.charAt(i);
            switch (c) {
                case '<' -> b.append("\\u003c");
                case '>' -> b.append("\\u003e");
                case '&' -> b.append("\\u0026");
                case ' ' -> b.append("\\u2028");
                case ' ' -> b.append("\\u2029");
                default -> b.append(c);
            }
        }
        return b.toString();
    }
}
