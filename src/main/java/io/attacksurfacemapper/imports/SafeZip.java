package io.attacksurfacemapper.imports;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Reads a small archive fully into memory. Nothing is ever extracted to disk. Rejects path traversal and absolute
 * names, bounds entry count, per-entry and total inflated bytes (counted while inflating, not from headers) and the
 * compression ratio.
 */
public final class SafeZip {
    private SafeZip() {}

    public static Map<String, byte[]> read(InputStream in, long compressedSize, Set<String> wanted) throws IOException {
        Map<String, byte[]> out = new LinkedHashMap<>();
        long total = 0;
        int entries = 0;
        try (ZipInputStream z = new ZipInputStream(in)) {
            ZipEntry e;
            byte[] buf = new byte[65536];
            while ((e = z.getNextEntry()) != null) {
                if (++entries > ImportLimits.MAX_ZIP_ENTRIES) throw new IOException("Archive has too many entries");
                String name = e.getName();
                if (!safeName(name)) throw new IOException("Unsafe entry name in archive: " + printable(name));
                if (e.isDirectory() || !wanted.contains(name)) continue;
                ByteArrayOutputStream o = new ByteArrayOutputStream();
                long n = 0;
                int r;
                while ((r = z.read(buf)) > 0) {
                    n += r;
                    total += r;
                    if (n > ImportLimits.MAX_ZIP_ENTRY) throw new IOException("Archive entry too large: " + name);
                    if (total > ImportLimits.MAX_ZIP_TOTAL) throw new IOException("Archive expands beyond the limit");
                    if (compressedSize > 0 && total > 1_048_576 && total / Math.max(1, compressedSize) > ImportLimits.MAX_ZIP_RATIO) {
                        throw new IOException("Archive compression ratio is suspicious (possible zip bomb)");
                    }
                    o.write(buf, 0, r);
                }
                if (out.put(name, o.toByteArray()) != null) throw new IOException("Duplicate entry in archive: " + name);
            }
        }
        return out;
    }

    static boolean safeName(String name) {
        if (name == null || name.isEmpty() || name.length() > 255) return false;
        if (name.startsWith("/") || name.startsWith("\\") || name.contains("\\") || name.contains("\0")) return false;
        if (name.length() > 1 && name.charAt(1) == ':') return false;
        for (String part : name.split("/")) if (part.equals("..")) return false;
        return true;
    }

    static String printable(String s) {
        return s == null ? "" : s.replaceAll("[^\\x20-\\x7e]", "?");
    }
}
