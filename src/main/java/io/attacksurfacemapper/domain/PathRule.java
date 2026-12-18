package io.attacksurfacemapper.domain;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Project-specific normalization override. {@code pattern} is a path where {@code *} matches one segment and
 * {@code **} any number of trailing segments. KEEP_LITERAL splits (keeps raw paths); TEMPLATE merges matching
 * paths into {@code template}, whose {@code {name}} placeholders line up with the pattern's wildcards.
 */
public record PathRule(String id, String origin, String pattern, Action action, String template, boolean enabled) {
    public enum Action { KEEP_LITERAL, TEMPLATE }

    public PathRule {
        if (origin == null || origin.isBlank()) origin = "*";
    }

    public boolean appliesTo(Origin o) {
        return origin.equals("*") || origin.equalsIgnoreCase(o.key()) || origin.equalsIgnoreCase(o.host());
    }

    public Pattern compiled() {
        StringBuilder re = new StringBuilder("^");
        List<String> parts = new ArrayList<>(List.of(pattern.split("/", -1)));
        for (int i = 0; i < parts.size(); i++) {
            String p = parts.get(i);
            if (i > 0) re.append('/');
            if (p.equals("**")) re.append(".*");
            else if (p.equals("*")) re.append("[^/]+");
            else re.append(Pattern.quote(p));
        }
        return Pattern.compile(re.append('$').toString());
    }
}
