package io.attacksurfacemapper.export;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import io.attacksurfacemapper.domain.Redaction;
import io.attacksurfacemapper.domain.Sensitive;
import io.attacksurfacemapper.util.Json;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Removes secrets from export data: sensitive headers, cookies, sensitive parameter values (query, form, multipart,
 * JSON, GraphQL variables, HTML hidden/password inputs), token-shaped values anywhere, and secrets in free text
 * (notes, evidence text, imported issue details). Counts what it changed so the operator can see it.
 */
public final class Redactor {
    private static final Pattern INPUT = Pattern.compile("(?i)<input\\b[^>]*>");
    private static final Pattern ATTR_NAME = Pattern.compile("(?i)\\bname\\s*=\\s*[\"']([^\"']*)[\"']");
    private static final Pattern ATTR_TYPE = Pattern.compile("(?i)\\btype\\s*=\\s*[\"']?(password|hidden)");
    private static final Pattern ATTR_VALUE = Pattern.compile("(?i)(\\bvalue\\s*=\\s*)([\"'])(.*?)\\2");
    private static final Pattern META_CSRF = Pattern.compile("(?i)(<meta\\b[^>]*name\\s*=\\s*[\"'][^\"']*(csrf|xsrf|token)[^\"']*[\"'][^>]*content\\s*=\\s*)([\"'])(.*?)\\3");
    private static final Pattern MULTIPART_PART = Pattern.compile("(?is)(content-disposition:[^\\r\\n]*\\bname=\"([^\"]*)\"[^\\r\\n]*\\r?\\n(?:[^\\r\\n]+\\r?\\n)*\\r?\\n)(.*?)(\\r?\\n--)");

    private final Map<String, Integer> counts = new TreeMap<>();

    public Map<String, Integer> counts() { return Map.copyOf(counts); }

    public int total() { return counts.values().stream().mapToInt(Integer::intValue).sum(); }

    private void count(String what) {
        counts.merge(what, 1, Integer::sum);
    }

    private String counted(String before, String after, String what) {
        if (before != null && !before.equals(after)) count(what);
        return after;
    }

    // ------------------------------------------------------------------ model documents

    /** Redacts the project document tree in place. */
    public void tree(JsonNode node) {
        walk(node, null);
    }

    private void walk(JsonNode node, String field) {
        if (node instanceof ObjectNode o) {
            // Parameter statistics: a sensitive parameter never keeps samples (defence in depth; capture already skips them).
            if (o.has("name") && o.has("samples") && o.get("name").isTextual() && Sensitive.isSensitiveName(o.get("name").asText())
                    && o.get("samples").size() > 0) {
                o.putArray("samples");
                count("parameter samples");
            }
            List<String> names = new ArrayList<>();
            o.fieldNames().forEachRemaining(names::add);
            for (String n : names) {
                JsonNode v = o.get(n);
                if (v.isTextual()) o.set(n, TextNode.valueOf(text(v.asText(), n)));
                else walk(v, n);
            }
        } else if (node instanceof ArrayNode a) {
            for (int i = 0; i < a.size(); i++) {
                JsonNode v = a.get(i);
                if (v.isTextual()) a.set(i, TextNode.valueOf(text(v.asText(), field)));
                else walk(v, field);
            }
        }
    }

    private String text(String s, String field) {
        if (s.isEmpty()) return s;
        String f = field == null ? "" : field.toLowerCase(Locale.ROOT);
        String out = f.equals("examples") || f.equals("url") || f.equals("target") || f.equals("example") ? Redaction.target(s) : Redaction.text(s);
        return counted(s, out, "values in text");
    }

    // ------------------------------------------------------------------ HTTP records

    public void record(ExportRecord r) {
        r.url = counted(r.url, Redaction.target(r.url), "URL parameters");
        r.requestHeaders = headers(r.requestHeaders);
        r.responseHeaders = headers(r.responseHeaders);
        if ("text".equals(r.requestBodyEncoding)) r.requestBody = body(r.requestBody, r.header(r.requestHeaders, "Content-Type"));
        else if (r.requestBody != null) dropBinary(r, true);
        if ("text".equals(r.responseBodyEncoding)) r.responseBody = body(r.responseBody, r.header(r.responseHeaders, "Content-Type"));
        else if (r.responseBody != null) dropBinary(r, false);
    }

    private void dropBinary(ExportRecord r, boolean request) {
        count("binary bodies omitted");
        if (request) {
            r.requestBody = null;
            r.requestBodyEncoding = null;
        } else {
            r.responseBody = null;
            r.responseBodyEncoding = null;
        }
        r.note = "binary body omitted from redacted export";
    }

    List<ExportRecord.H> headers(List<ExportRecord.H> hs) {
        List<ExportRecord.H> out = new ArrayList<>();
        for (ExportRecord.H h : hs) {
            String n = h.name().toLowerCase(Locale.ROOT);
            String v = h.value();
            String nv;
            if (n.equals("cookie")) nv = cookies(v, ";");
            else if (n.equals("set-cookie")) nv = setCookie(v);
            else if (Sensitive.isSensitiveHeader(n)) nv = Redaction.MASK;
            else if (n.equals("location") || n.equals("referer") || n.equals("content-location") || n.equals("origin")) nv = Redaction.target(v);
            else nv = Redaction.text(v);
            if (!nv.equals(v)) count("headers");
            out.add(new ExportRecord.H(h.name(), nv));
        }
        return out;
    }

    private static String cookies(String v, String sep) {
        StringBuilder b = new StringBuilder();
        for (String part : v.split(sep)) {
            String p = part.strip();
            if (p.isEmpty()) continue;
            int eq = p.indexOf('=');
            if (b.length() > 0) b.append("; ");
            b.append(eq < 0 ? p : p.substring(0, eq) + "=" + Redaction.MASK);
        }
        return b.toString();
    }

    private static String setCookie(String v) {
        int semi = v.indexOf(';');
        String first = semi < 0 ? v : v.substring(0, semi);
        int eq = first.indexOf('=');
        String masked = eq < 0 ? first : first.substring(0, eq) + "=" + Redaction.MASK;
        return masked + (semi < 0 ? "" : v.substring(semi));
    }

    String body(String body, String contentType) {
        if (body == null || body.isEmpty()) return body;
        String ct = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        String out = body;
        String t = body.stripLeading();
        if (ct.contains("json") || ct.contains("graphql") || t.startsWith("{") || t.startsWith("[")) {
            JsonNode n = Json.tryParse(body);
            if (n != null) {
                Redactor inner = new Redactor();
                inner.jsonBody(n);
                if (inner.total() > 0) {
                    out = Json.write(n);
                }
                return counted(body, Redaction.values(out), "body values");
            }
        }
        if (ct.contains("multipart/")) out = multipart(out);
        if (ct.contains("html") || t.startsWith("<")) out = html(out);
        out = Redaction.text(out);
        return counted(body, out, "body values");
    }

    /** JSON bodies: every value under a sensitive key is masked, whatever its type. */
    private void jsonBody(JsonNode node) {
        if (node instanceof ObjectNode o) {
            Iterator<Map.Entry<String, JsonNode>> it = o.properties().iterator();
            List<String> mask = new ArrayList<>();
            while (it.hasNext()) {
                var e = it.next();
                if (Sensitive.isSensitiveName(e.getKey()) && !e.getValue().isNull() && (e.getValue().isValueNode())) mask.add(e.getKey());
                else jsonBody(e.getValue());
            }
            for (String k : mask) {
                o.put(k, Redaction.MASK);
                count("json");
            }
        } else if (node instanceof ArrayNode a) {
            for (JsonNode v : a) jsonBody(v);
        }
    }

    private static String multipart(String body) {
        Matcher m = MULTIPART_PART.matcher(body);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String repl = Sensitive.isSensitiveName(m.group(2)) ? m.group(1) + Redaction.MASK + m.group(4) : m.group();
            m.appendReplacement(sb, Matcher.quoteReplacement(repl));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String html(String body) {
        Matcher m = INPUT.matcher(body);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String tag = m.group();
            Matcher nm = ATTR_NAME.matcher(tag);
            boolean sensitive = ATTR_TYPE.matcher(tag).find() && (tag.toLowerCase(Locale.ROOT).contains("password")
                    || nm.find() && Sensitive.isSensitiveName(nm.group(1)));
            if (!sensitive) {
                nm.reset();
                sensitive = nm.find() && Sensitive.isSensitiveName(nm.group(1));
            }
            String out = sensitive ? ATTR_VALUE.matcher(tag).replaceAll(x -> Matcher.quoteReplacement(x.group(1) + x.group(2) + Redaction.MASK + x.group(2))) : tag;
            m.appendReplacement(sb, Matcher.quoteReplacement(out));
        }
        m.appendTail(sb);
        return META_CSRF.matcher(sb.toString()).replaceAll(x -> Matcher.quoteReplacement(x.group(1) + x.group(3) + Redaction.MASK + x.group(3)));
    }
}
