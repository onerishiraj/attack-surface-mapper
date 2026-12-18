package io.attacksurfacemapper.graph;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Extracts link targets from HTML with a bounded regex scan (no DOM, no script execution). Forms keep their method
 * so a POST form action becomes a POST reference.
 */
public final class LinkExtractor {
    public record Link(String url, String method, String kind) {}

    private static final Pattern ATTR = Pattern.compile("<(a|link|script|img|iframe|frame|form|area|source|embed)\\b([^>]{0,2000})>",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern HREF = Pattern.compile("\\b(href|src|action|formaction)\\s*=\\s*(\"([^\"]{0,2048})\"|'([^']{0,2048})'|([^\\s>]{1,2048}))",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern METHOD = Pattern.compile("\\bmethod\\s*=\\s*[\"']?([a-zA-Z]+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern BASE = Pattern.compile("<base\\b[^>]*\\bhref\\s*=\\s*[\"']([^\"']+)[\"']", Pattern.CASE_INSENSITIVE);

    private LinkExtractor() {}

    public static String baseHref(String html) {
        Matcher m = BASE.matcher(html);
        return m.find() ? unescape(m.group(1)) : null;
    }

    public static List<Link> extract(String html, int max) {
        if (html == null) return List.of();
        Set<String> seen = new LinkedHashSet<>();
        List<Link> out = new ArrayList<>();
        Matcher tag = ATTR.matcher(html);
        while (tag.find() && out.size() < max) {
            String name = tag.group(1).toLowerCase(Locale.ROOT);
            String attrs = tag.group(2);
            Matcher h = HREF.matcher(attrs);
            while (h.find() && out.size() < max) {
                String v = h.group(3) != null ? h.group(3) : h.group(4) != null ? h.group(4) : h.group(5);
                if (v == null) continue;
                v = unescape(v.strip());
                String method = "GET";
                if (name.equals("form")) {
                    Matcher mm = METHOD.matcher(attrs);
                    if (mm.find()) method = mm.group(1).toUpperCase(Locale.ROOT);
                    if (!method.equals("POST")) method = "GET";
                    if (v.isEmpty()) continue;
                }
                if (seen.add(method + " " + v)) out.add(new Link(v, method, name));
            }
        }
        return out;
    }

    static String unescape(String s) {
        return s.replace("&amp;", "&").replace("&#38;", "&").replace("&quot;", "\"").replace("&#x2F;", "/").replace("&#47;", "/");
    }
}
