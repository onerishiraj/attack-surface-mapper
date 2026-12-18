package io.attacksurfacemapper.export;

import java.util.Map;

/** Test helper shared with other packages. */
public final class ExportTestAccess {
    private ExportTestAccess() {}

    public static Map<String, String> unzip(byte[] zip) throws Exception {
        return new java.util.LinkedHashMap<>(ExportTest.unzip(zip));
    }
}
