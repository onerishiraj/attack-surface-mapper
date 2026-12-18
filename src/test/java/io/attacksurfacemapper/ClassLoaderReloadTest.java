package io.attacksurfacemapper;

import org.junit.jupiter.api.Test;

import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Simulates Burp unloading and reloading the extension: the packaged JAR is loaded in two independent
 * class loaders in the same JVM and the SQLite native library must work in both (no "already loaded in
 * another classloader" UnsatisfiedLinkError). Requires the jar task to have run first (CI: `./gradlew jar test`).
 */
class ClassLoaderReloadTest {
    @Test
    @SuppressWarnings("unchecked")
    void sqliteWorksAfterReloadInFreshClassLoader() throws Exception {
        Path jar;
        try (var s = Files.list(Path.of("build/libs"))) {
            jar = s.filter(p -> p.getFileName().toString().endsWith(".jar")).findFirst().orElse(null);
        } catch (java.io.IOException e) {
            jar = null;
        }
        assumeTrue(jar != null, "packaged jar not built yet");
        final String jarName = jar.getFileName().toString();
        for (int i = 0; i < 2; i++) {
            try (URLClassLoader cl = new URLClassLoader(new URL[]{jar.toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
                Class<?> diag = Class.forName("io.attacksurfacemapper.extension.Diagnostics", true, cl);
                List<String> lines = (List<String>) diag.getMethod("run").invoke(null);
                assertTrue(lines.stream().anyMatch(l -> l.startsWith("SQLite: ok")), "load " + i + ": " + lines);
                assertTrue(lines.stream().anyMatch(l -> l.startsWith("Jackson loaded from:") && l.contains(jarName)), lines.toString());
            }
        }
    }
}
