package io.attacksurfacemapper.graph;

import com.fasterxml.jackson.databind.JsonNode;
import io.attacksurfacemapper.domain.ResponseData;
import io.attacksurfacemapper.util.Json;

import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/** JSON response field paths (names only, never values) used for schema-change detection in snapshot diffs. */
public final class ResponseShape {
    private static final int MAX_FIELDS = 120;
    private static final int MAX_DEPTH = 4;

    private ResponseShape() {}

    public static Set<String> fields(ResponseData r) {
        if (r == null || r.body() == null || r.body().length == 0 || r.body().length > 2_000_000) return Set.of();
        String ct = r.contentType();
        if (ct == null || !ct.toLowerCase(java.util.Locale.ROOT).contains("json")) return Set.of();
        JsonNode n = Json.tryParse(new String(r.body(), StandardCharsets.UTF_8));
        if (n == null) return Set.of();
        Set<String> out = new TreeSet<>();
        walk(n, "", 0, out);
        return out;
    }

    private static void walk(JsonNode n, String prefix, int depth, Set<String> out) {
        if (depth > MAX_DEPTH || out.size() >= MAX_FIELDS) return;
        if (n.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> it = n.properties().iterator();
            while (it.hasNext() && out.size() < MAX_FIELDS) {
                var e = it.next();
                String p = prefix.isEmpty() ? e.getKey() : prefix + "." + e.getKey();
                out.add(p);
                walk(e.getValue(), p, depth + 1, out);
            }
        } else if (n.isArray() && !n.isEmpty()) {
            walk(n.get(0), prefix + "[]", depth + 1, out);
        }
    }
}
