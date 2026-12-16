package io.surfaceatlas.extension;

import burp.api.montoya.persistence.Preferences;
import io.surfaceatlas.settings.Prefs;

/** Global preferences stored in Burp's per-user extension preferences (survive project changes and restarts). */
final class BurpPrefs implements Prefs {
    private final Preferences p;

    BurpPrefs(Preferences p) {
        this.p = p;
    }

    @Override
    public String get(String key) {
        try {
            return p.getString("surface-atlas." + key);
        } catch (RuntimeException e) {
            return null;
        }
    }

    @Override
    public void put(String key, String value) {
        if (value == null) p.deleteString("surface-atlas." + key);
        else p.setString("surface-atlas." + key, value);
    }
}
