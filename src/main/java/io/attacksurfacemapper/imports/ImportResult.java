package io.attacksurfacemapper.imports;

import io.attacksurfacemapper.capture.RecordImporter;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/** What an import did: outcome counts plus human-readable warnings (skipped items, limits reached). */
public final class ImportResult {
    public final String format;
    public final Map<RecordImporter.Outcome, Long> counts = new EnumMap<>(RecordImporter.Outcome.class);
    public final List<String> warnings = new ArrayList<>();
    public long items;

    public ImportResult(String format) { this.format = format; }

    public long count(RecordImporter.Outcome o) { return counts.getOrDefault(o, 0L); }

    public void warn(String w) {
        if (warnings.size() < 50) warnings.add(w);
        else if (warnings.size() == 50) warnings.add("… more warnings omitted");
    }

    public String summary() {
        StringBuilder b = new StringBuilder(format).append(": ").append(items).append(" items read");
        counts.forEach((k, v) -> b.append(", ").append(v).append(' ').append(k.name().toLowerCase().replace('_', ' ')));
        if (!warnings.isEmpty()) b.append(" (").append(warnings.size()).append(" warnings)");
        return b.toString();
    }
}
