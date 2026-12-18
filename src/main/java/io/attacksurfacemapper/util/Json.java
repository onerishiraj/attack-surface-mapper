package io.attacksurfacemapper.util;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;

/** Shared Jackson configuration with input limits suitable for untrusted target content. */
public final class Json {
    private static final JsonFactory FACTORY = JsonFactory.builder()
            .streamReadConstraints(StreamReadConstraints.builder()
                    .maxNestingDepth(64)
                    .maxStringLength(20_000_000)
                    .maxNumberLength(200)
                    .maxDocumentLength(200_000_000L)
                    .build())
            .build();

    public static final ObjectMapper MAPPER = JsonMapper.builder(FACTORY)
            .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS)
            .enable(SerializationFeature.INDENT_OUTPUT)
            .build();

    /** Compact mapper for storage (no indentation). */
    public static final ObjectMapper COMPACT = MAPPER.copy().disable(SerializationFeature.INDENT_OUTPUT);

    private Json() {}

    /** Parses JSON or returns null when the text is not JSON; never throws on malformed input. */
    public static JsonNode tryParse(String text) {
        if (text == null) return null;
        String t = text.strip();
        if (t.isEmpty() || (t.charAt(0) != '{' && t.charAt(0) != '[')) return null;
        try {
            return MAPPER.readTree(t);
        } catch (Exception e) {
            return null;
        }
    }

    public static String write(Object o) {
        try {
            return COMPACT.writeValueAsString(o);
        } catch (Exception e) {
            throw new IllegalStateException("JSON serialization failed for " + o.getClass().getSimpleName(), e);
        }
    }

    public static <T> T read(String json, Class<T> type) {
        try {
            return COMPACT.readValue(json, type);
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid stored JSON for " + type.getSimpleName() + ": " + e.getMessage(), e);
        }
    }
}
