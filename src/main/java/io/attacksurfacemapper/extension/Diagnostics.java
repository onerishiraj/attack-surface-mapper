package io.attacksurfacemapper.extension;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.attacksurfacemapper.project.SqliteSupport;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

/** Startup self-checks that prove bundled dependencies work inside Burp's extension class loader. */
public final class Diagnostics {
    private Diagnostics() {}

    public static List<String> run() {
        List<String> out = new ArrayList<>();
        out.add("Java " + System.getProperty("java.version") + " (" + System.getProperty("java.vendor") + ")");
        out.add("Jackson loaded from: " + location(ObjectMapper.class));
        out.add("SQLite: " + sqliteProbe());
        return out;
    }

    static String location(Class<?> c) {
        CodeSource cs = c.getProtectionDomain().getCodeSource();
        return cs == null ? "unknown" : String.valueOf(cs.getLocation());
    }

    static String sqliteProbe() {
        Path dir = null;
        try {
            dir = Files.createTempDirectory(io.attacksurfacemapper.Product.SLUG + "-probe");
            Path db = dir.resolve("probe.db");
            try (Connection c = SqliteSupport.open(db); Statement s = c.createStatement()) {
                s.execute("create table t(v text)");
                s.execute("insert into t values('ok')");
                try (ResultSet rs = s.executeQuery("select v, sqlite_version() from t")) {
                    rs.next();
                    return rs.getString(1) + " (engine " + rs.getString(2) + ")";
                }
            }
        } catch (Exception | LinkageError e) {
            return "FAILED: " + e;
        } finally {
            if (dir != null) {
                try (var files = Files.walk(dir)) {
                    files.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
                } catch (Exception ignored) {
                    // best effort cleanup of temp probe
                }
            }
        }
    }
}
