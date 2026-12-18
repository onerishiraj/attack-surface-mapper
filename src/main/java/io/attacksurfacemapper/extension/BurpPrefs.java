package io.attacksurfacemapper.extension;

import burp.api.montoya.persistence.Preferences;
import io.attacksurfacemapper.settings.Prefs;

/** Global preferences stored in Burp's per-user extension preferences (survive project changes and restarts). */
final class BurpPrefs implements Prefs {
    private final Preferences p;

    BurpPrefs(Preferences p) {
        this.p = p;
    }

    @Override
    public String get(String key) {
        try {
            return p.getString("attack-surface-mapper." + key);
        } catch (RuntimeException e) {
            return null;
        }
    }

    @Override
    public void put(String key, String value) {
        if (value == null) p.deleteString("attack-surface-mapper." + key);
        else p.setString("attack-surface-mapper." + key, value);
    }
}
