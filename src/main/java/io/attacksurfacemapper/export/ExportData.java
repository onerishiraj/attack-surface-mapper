package io.attacksurfacemapper.export;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.List;
import java.util.Map;

/**
 * Everything a writer may output, already scoped and (by default) redacted. Writers never read the live model or
 * the project database, so nothing can bypass redaction.
 */
public record ExportData(String projectName, long generatedAt, ExportOptions options, ObjectNode data, List<ExportRecord> records,
                         Map<String, Integer> redactions) {
    public static final int SCHEMA_VERSION = 1;
    public static final String FORMAT = io.attacksurfacemapper.Product.EXPORT_FORMAT;

    public ArrayNode array(String name) {
        JsonNode n = data.get(name);
        return n instanceof ArrayNode a ? a : data.arrayNode();
    }

    public boolean redacted() { return options.redact(); }
}
