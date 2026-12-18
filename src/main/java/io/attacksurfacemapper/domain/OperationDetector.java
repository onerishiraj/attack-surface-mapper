package io.attacksurfacemapper.domain;

import com.fasterxml.jackson.databind.JsonNode;
import io.attacksurfacemapper.util.Json;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Detects operations that share one URL. Unknown, anonymous and batched GraphQL requests are kept apart by a
 * document fingerprint instead of being merged into a single "graphql" endpoint.
 */
public final class OperationDetector {
    private static final Pattern GQL_DEF = Pattern.compile("^\\s*(query|mutation|subscription)\\b\\s*([_A-Za-z][_0-9A-Za-z]*)?");
    private static final Pattern SOAP_BODY = Pattern.compile("<(?:[\\w.-]+:)?Body\\b[^>]*>\\s*<(?:[\\w.-]+:)?([\\w.-]+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern ACTION_VALUE = Pattern.compile("[A-Za-z_][\\w.\\-]{0,48}");

    public static final List<String> DEFAULT_ROUTING_PARAMS = List.of("action", "act", "op", "operation", "cmd", "command",
            "do", "func", "function", "method", "task", "controller", "module", "route");

    private final Set<String> routingParams;
    private final boolean splitGraphql;

    public OperationDetector(List<String> routingParams, boolean splitGraphql) {
        this.routingParams = Set.copyOf(routingParams.stream().map(s -> s.toLowerCase(Locale.ROOT)).toList());
        this.splitGraphql = splitGraphql;
    }

    public static OperationDetector defaults() {
        return new OperationDetector(DEFAULT_ROUTING_PARAMS, true);
    }

    public Operation detect(String method, UrlParts url, List<Header> headers, byte[] body) {
        String ct = lower(Header.first(headers, "Content-Type"));
        String bodyText = body == null || body.length == 0 ? null : new String(body, StandardCharsets.UTF_8);
        if (splitGraphql && looksGraphql(url.path(), ct, bodyText)) {
            Operation op = graphql(url, ct, bodyText);
            if (op != null) return op;
        }
        Operation soap = soap(headers, ct, bodyText);
        if (soap != null) return soap;
        String action = routingAction(url.query());
        if (action == null && bodyText != null && ct.contains("application/x-www-form-urlencoded") && bodyText.length() < 65536) {
            action = routingAction(bodyText);
        }
        return action == null ? null : new Operation(Operation.Kind.QUERY_ACTION, "action:" + action, action);
    }

    private static boolean looksGraphql(String path, String ct, String body) {
        if (path.toLowerCase(Locale.ROOT).contains("graphql") || ct.contains("graphql")) return true;
        return body != null && body.length() < 2_000_000 && body.contains("\"query\"")
                && (body.contains("query") && (body.contains("{") || body.contains("mutation")));
    }

    private Operation graphql(UrlParts url, String ct, String body) {
        if (body != null && ct.contains("application/graphql")) return gqlFromDocument(body, null);
        JsonNode root = Json.tryParse(body);
        if (root != null && root.isArray()) {
            StringBuilder names = new StringBuilder();
            for (JsonNode n : root) names.append(n.path("operationName").asText("")).append('|').append(n.path("query").asText("")).append('\n');
            String fp = Ids.hex(names.toString(), 4);
            return new Operation(Operation.Kind.GRAPHQL, "gql:batch[" + root.size() + "]#" + fp, "batch of " + root.size() + " #" + fp);
        }
        if (root != null && root.isObject() && root.has("query")) {
            String opName = root.path("operationName").isTextual() ? root.path("operationName").asText() : null;
            return gqlFromDocument(root.path("query").asText(""), opName);
        }
        if (root != null && root.isObject() && root.has("extensions") && root.path("extensions").has("persistedQuery")) {
            String hash = root.path("extensions").path("persistedQuery").path("sha256Hash").asText("");
            String opName = root.path("operationName").asText("");
            String id = opName.isEmpty() ? "persisted#" + hash.substring(0, Math.min(8, hash.length())) : opName;
            return new Operation(Operation.Kind.GRAPHQL, "gql:" + id, id);
        }
        String q = queryParam(url.query(), "query");
        if (q != null) return gqlFromDocument(q, queryParam(url.query(), "operationName"));
        return null;
    }

    static Operation gqlFromDocument(String document, String operationName) {
        String doc = document == null ? "" : document;
        Matcher m = GQL_DEF.matcher(doc);
        String type = "query";
        String name = null;
        if (m.find()) {
            type = m.group(1);
            name = m.group(2);
        }
        if (operationName != null && !operationName.isBlank()) name = operationName;
        if (name == null || name.isBlank()) {
            String fp = Ids.hex(doc.replaceAll("\\s+", " ").strip(), 4);
            return new Operation(Operation.Kind.GRAPHQL, "gql:" + type + " anonymous#" + fp, type + " (anonymous #" + fp + ")");
        }
        return new Operation(Operation.Kind.GRAPHQL, "gql:" + type + " " + name, type + " " + name);
    }

    private static Operation soap(List<Header> headers, String ct, String body) {
        String action = Header.first(headers, "SOAPAction");
        if (action != null) {
            action = action.replace("\"", "").strip();
            if (!action.isEmpty()) {
                String shortName = action.substring(Math.max(action.lastIndexOf('/'), action.lastIndexOf('#')) + 1);
                return new Operation(Operation.Kind.SOAP, "soap:" + action, shortName.isEmpty() ? action : shortName);
            }
        }
        if (ct.contains("soap+xml") || (ct.contains("xml") && body != null && body.contains("Envelope"))) {
            int ai = ct.indexOf("action=");
            if (ai >= 0) {
                String a = ct.substring(ai + 7).split(";")[0].replace("\"", "").strip();
                if (!a.isEmpty()) return new Operation(Operation.Kind.SOAP, "soap:" + a, a);
            }
            if (body != null && body.length() < 2_000_000) {
                Matcher m = SOAP_BODY.matcher(body);
                if (m.find()) return new Operation(Operation.Kind.SOAP, "soap:" + m.group(1), m.group(1));
            }
        }
        return null;
    }

    private String routingAction(String query) {
        if (query == null || query.isEmpty() || routingParams.isEmpty()) return null;
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) continue;
            String name = decode(pair.substring(0, eq)).toLowerCase(Locale.ROOT);
            if (!routingParams.contains(name)) continue;
            String value = decode(pair.substring(eq + 1));
            if (ACTION_VALUE.matcher(value).matches()) return name + "=" + value;
        }
        return null;
    }

    static String queryParam(String query, String name) {
        if (query == null) return null;
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0 && decode(pair.substring(0, eq)).equals(name)) return decode(pair.substring(eq + 1));
        }
        return null;
    }

    static String decode(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return s;
        }
    }

    private static String lower(String s) {
        return s == null ? "" : s.toLowerCase(Locale.ROOT);
    }
}
