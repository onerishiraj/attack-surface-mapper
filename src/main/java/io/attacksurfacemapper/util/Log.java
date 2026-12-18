package io.attacksurfacemapper.util;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.function.Consumer;

/**
 * Extension log: Burp's output/error panes plus a size-bounded local file (<home>/logs/<product>.log).
 * Callers must never pass request/response content, cookies or tokens; only counts, ids and error summaries.
 */
public final class Log {
    private static final long MAX_FILE = 2_000_000;
    private static volatile Consumer<String> out = System.out::println;
    private static volatile Consumer<String> err = System.err::println;
    private static volatile Path file;

    private Log() {}

    public static void configure(Consumer<String> output, Consumer<String> error, Path logFile) {
        out = output;
        err = error;
        file = logFile;
    }

    public static void info(String msg) {
        out.accept(msg);
        append("INFO  " + msg);
    }

    /** Logs to Burp's error output with the full stack trace (including causes), and to the log file. */
    public static void error(String msg, Throwable t) {
        String line = msg + (t == null ? "" : ": " + t);
        if (t == null) {
            err.accept(line);
            append("ERROR " + line);
            return;
        }
        java.io.StringWriter sw = new java.io.StringWriter();
        t.printStackTrace(new java.io.PrintWriter(sw));
        String trace = sw.toString().stripTrailing();
        err.accept(msg + "\n" + trace);
        append("ERROR " + msg + "\n" + trace);
    }

    private static synchronized void append(String line) {
        Path f = file;
        if (f == null) return;
        try {
            Files.createDirectories(f.getParent());
            if (Files.exists(f) && Files.size(f) > MAX_FILE) {
                Files.move(f, f.resolveSibling(f.getFileName() + ".1"), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            }
            Files.writeString(f, Instant.now() + " " + line + System.lineSeparator(), StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException ignored) {
            // logging must never break the extension
        }
    }
}
