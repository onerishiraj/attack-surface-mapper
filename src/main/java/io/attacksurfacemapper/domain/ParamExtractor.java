package io.attacksurfacemapper.domain;

import com.fasterxml.jackson.databind.JsonNode;
import io.attacksurfacemapper.util.Json;
import io.attacksurfacemapper.util.SafeXml;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Extracts the parameter inventory of a request: names, locations and value shapes, with bounded work. */
public final class ParamExtractor {
    private static final int MAX_PARAMS = 400;
    private static final int MAX_JSON_DEPTH = 10;
    private static final int MAX_BODY_PARSE = 1_048_576;
    private static final int SAMPLE_MAX = 64;
    private static final Set<String> SKIP_HEADERS = Set.of("host", "content-length", "connection", "keep-alive",
            "transfer-encoding", "te", "upgrade", "accept-encoding", "pragma", "cache-control", "sec-fetch-site",
            "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
            "upgrade-insecure-requests", "priority", "dnt", "if-none-match", "if-modified-since", ":authority",
            ":method", ":path", ":scheme", "referer", "origin", "user-agent", "accept", "accept-language");
    private static final Pattern MULTIPART_NAME = Pattern.compile("Content-Disposition:[^\\r\\n]*?\\bname=\"([^\"]{1,200})\"(?:[^\\r\\n]*?\\bfilename=\"([^\"]*)\")?", Pattern.CASE_INSENSITIVE);

    private final boolean keepSamples;

    public ParamExtractor(boolean keepSamples) {
        this.keepSamples = keepSamples;
    }

    public List<ParamObservation> extract(RouteTemplate route, UrlParts url, List<Header> headers, byte[] body, Operation op) {
        List<ParamObservation> out = new ArrayList<>();
        int idx = 0;
        Set<String> used = new HashSet<>();
        for (RouteTemplate.Segment s : route.segments()) {
            if (!s.dynamic()) continue;
            String base = s.normalized().replaceAll("[{}]", "");
            String name = base;
            while (!used.add(name)) name = base + (++idx + 1);
            add(out, ParamLocation.PATH, name, s.raw());
        }
        queryLike(out, ParamLocation.QUERY, url.query());
        String cookie = null;
        for (Header h : headers) {
            String n = h.lowerName();
            if (n.equals("cookie")) {
                cookie = cookie == null ? h.value() : cookie + "; " + h.value();
                continue;
            }
            if (SKIP_HEADERS.contains(n)) continue;
            add(out, ParamLocation.HEADER, h.name(), h.value());
        }
        if (cookie != null) {
            for (String c : cookie.split(";")) {
                int eq = c.indexOf('=');
                if (eq > 0) add(out, ParamLocation.COOKIE, c.substring(0, eq).strip(), c.substring(eq + 1).strip());
            }
        }
        if (body != null && body.length > 0) bodyParams(out, Header.first(headers, "Content-Type"), body, op);
        return out.size() > MAX_PARAMS ? out.subList(0, MAX_PARAMS) : out;
    }

    private void bodyParams(List<ParamObservation> out, String contentType, byte[] body, Operation op) {
        String ct = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        byte[] b = body.length > MAX_BODY_PARSE ? java.util.Arrays.copyOf(body, MAX_BODY_PARSE) : body;
        String text = new String(b, StandardCharsets.UTF_8);
        if (ct.contains("x-www-form-urlencoded")) {
            queryLike(out, ParamLocation.FORM, text);
        } else if (ct.contains("multipart/")) {
            Matcher m = MULTIPART_NAME.matcher(text);
            while (m.find() && out.size() < MAX_PARAMS) {
                String fn = m.group(2);
                out.add(new ParamObservation(ParamLocation.MULTIPART, m.group(1), fn != null ? "file" : "field", 0,
                        Sensitive.isSensitiveName(m.group(1)), null));
            }
        } else if (ct.contains("json") || ct.contains("graphql") || (ct.isEmpty() && text.stripLeading().startsWith("{"))) {
            JsonNode root = Json.tryParse(text);
            if (root == null) return;
            if (op != null && op.kind() == Operation.Kind.GRAPHQL) {
                JsonNode vars = root.isObject() ? root.path("variables") : null;
                if (vars != null && vars.isObject()) walkJson(out, ParamLocation.GRAPHQL_VARIABLE, "", vars, 0);
                return;
            }
            walkJson(out, ParamLocation.JSON, "", root, 0);
        } else if (ct.contains("xml")) {
            xml(out, b);
        }
    }

    private void walkJson(List<ParamObservation> out, ParamLocation loc, String prefix, JsonNode n, int depth) {
        if (out.size() >= MAX_PARAMS || depth > MAX_JSON_DEPTH) return;
        if (n.isObject()) {
            if (!prefix.isEmpty()) out.add(new ParamObservation(loc, prefix, "object", n.size(), Sensitive.isSensitiveName(leaf(prefix)), null));
            Iterator<Map.Entry<String, JsonNode>> it = n.properties().iterator();
            while (it.hasNext()) {
                var e = it.next();
                walkJson(out, loc, prefix.isEmpty() ? e.getKey() : prefix + "." + e.getKey(), e.getValue(), depth + 1);
            }
        } else if (n.isArray()) {
            out.add(new ParamObservation(loc, prefix.isEmpty() ? "[]" : prefix + "[]", "array", n.size(), Sensitive.isSensitiveName(leaf(prefix)), null));
            if (!n.isEmpty()) walkJson(out, loc, (prefix.isEmpty() ? "" : prefix) + "[]", n.get(0), depth + 1);
        } else if (!prefix.isEmpty() && !prefix.endsWith("[]")) {
            String type = n.isNumber() ? "number" : n.isBoolean() ? "boolean" : n.isNull() ? "null" : "string";
            add(out, loc, prefix, n.isNull() ? null : n.asText(), type);
        }
    }

    private void xml(List<ParamObservation> out, byte[] body) {
        try {
            Document d = SafeXml.documentBuilder().parse(new ByteArrayInputStream(body));
            walkXml(out, d.getDocumentElement(), "", 0);
        } catch (Exception ignored) {
            // malformed or DTD-bearing XML is not parsed: parameters stay unknown rather than guessed
        }
    }

    private void walkXml(List<ParamObservation> out, Element e, String prefix, int depth) {
        if (out.size() >= MAX_PARAMS || depth > MAX_JSON_DEPTH) return;
        String path = prefix.isEmpty() ? e.getLocalName() : prefix + "/" + e.getLocalName();
        boolean hasElementChild = false;
        for (Node c = e.getFirstChild(); c != null; c = c.getNextSibling()) {
            if (c instanceof Element ce) {
                hasElementChild = true;
                walkXml(out, ce, path, depth + 1);
            }
        }
        if (!hasElementChild) add(out, ParamLocation.XML, path, e.getTextContent());
    }

    private void queryLike(List<ParamObservation> out, ParamLocation loc, String q) {
        if (q == null || q.isEmpty()) return;
        for (String pair : q.split("&")) {
            if (pair.isEmpty() || out.size() >= MAX_PARAMS) continue;
            int eq = pair.indexOf('=');
            String name = OperationDetector.decode(eq >= 0 ? pair.substring(0, eq) : pair);
            String value = eq >= 0 ? OperationDetector.decode(pair.substring(eq + 1)) : "";
            add(out, loc, name, value);
        }
    }

    private void add(List<ParamObservation> out, ParamLocation loc, String name, String value) {
        add(out, loc, name, value, value == null ? "null" : inferType(value));
    }

    private void add(List<ParamObservation> out, ParamLocation loc, String name, String value, String type) {
        boolean sensitive = loc == ParamLocation.HEADER ? Sensitive.isSensitiveHeader(name) : Sensitive.isSensitiveName(name);
        String sample = null;
        if (keepSamples && !sensitive && value != null) sample = value.length() > SAMPLE_MAX ? value.substring(0, SAMPLE_MAX) + "…" : value;
        out.add(new ParamObservation(loc, name, type, value == null ? 0 : value.length(), sensitive, sample));
    }

    private static String leaf(String path) {
        int i = Math.max(path.lastIndexOf('.'), path.lastIndexOf('/'));
        return (i >= 0 ? path.substring(i + 1) : path).replace("[]", "");
    }

    static String inferType(String v) {
        if (v.isEmpty()) return "empty";
        if (v.matches("-?\\d{1,19}")) return "integer";
        if (v.matches("-?\\d+\\.\\d+")) return "number";
        if (v.equalsIgnoreCase("true") || v.equalsIgnoreCase("false")) return "boolean";
        if (v.matches("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")) return "uuid";
        if (v.matches("\\d{4}-\\d{2}-\\d{2}([T ].*)?")) return "date";
        if (v.contains("@") && v.matches("[^\\s@]+@[^\\s@]+\\.[^\\s@]+")) return "email";
        if (v.startsWith("http://") || v.startsWith("https://")) return "url";
        return "string";
    }
}
