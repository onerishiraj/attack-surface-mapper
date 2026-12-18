package io.attacksurfacemapper;

import io.attacksurfacemapper.extension.Diagnostics;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

class DiagnosticsTest {
    @Test
    void sqliteAndJacksonWork() {
        var lines = Diagnostics.run();
        assertTrue(lines.stream().anyMatch(l -> l.startsWith("SQLite: ok")), lines.toString());
    }
}
