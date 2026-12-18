package io.attacksurfacemapper.imports;

/** Hard limits for untrusted import files. */
public final class ImportLimits {
    public static final long MAX_STREAMED_FILE = 2L * 1024 * 1024 * 1024; // HAR / XML are streamed
    public static final long MAX_DOCUMENT_FILE = 64L * 1024 * 1024;        // YAML/JSON specs, URL lists, CSV
    public static final int MAX_ENTRIES = 2_000_000;
    public static final int MAX_ZIP_ENTRIES = 64;
    public static final long MAX_ZIP_ENTRY = 512L * 1024 * 1024;
    public static final long MAX_ZIP_TOTAL = 1024L * 1024 * 1024;
    public static final int MAX_ZIP_RATIO = 200;
    public static final int MAX_YAML_ALIASES = 50;
    public static final int MAX_YAML_DEPTH = 64;

    private ImportLimits() {}
}
