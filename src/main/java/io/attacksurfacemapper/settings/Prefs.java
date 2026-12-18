package io.attacksurfacemapper.settings;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Global (not per-project) preferences: last project, window geometry, theme, panel visibility. */
public interface Prefs {
    String get(String key);

    void put(String key, String value);

    default String get(String key, String def) {
        String v = get(key);
        return v == null ? def : v;
    }

    default boolean getBool(String key, boolean def) {
        String v = get(key);
        return v == null ? def : Boolean.parseBoolean(v);
    }

    /** In-memory implementation for tests and as fallback. */
    final class Memory implements Prefs {
        private final Map<String, String> map = new ConcurrentHashMap<>();

        @Override
        public String get(String key) { return map.get(key); }

        @Override
        public void put(String key, String value) {
            if (value == null) map.remove(key);
            else map.put(key, value);
        }
    }
}
