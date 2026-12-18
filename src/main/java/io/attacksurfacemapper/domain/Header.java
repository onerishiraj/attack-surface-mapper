package io.attacksurfacemapper.domain;

import java.util.List;
import java.util.Locale;

public record Header(String name, String value) {
    public static String first(List<Header> headers, String name) {
        if (headers == null) return null;
        for (Header h : headers) {
            if (h.name().equalsIgnoreCase(name)) return h.value();
        }
        return null;
    }

    public String lowerName() {
        return name.toLowerCase(Locale.ROOT);
    }
}
