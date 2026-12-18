package io.surfaceatlas;

import java.util.Set;

/**
 * Product identity: every user-visible product name, file name and format id comes from here.
 */
public final class Product {
    /** Display name used in Burp, window titles, dialogs, logs and reports. */
    public static final String NAME = "Surface Atlas \u2013 Attack Surface Mapper";
    /** Lower-case identifier for thread names, temp files and the default home folder. */
    public static final String SLUG = "surface-atlas";
    /** Folder under the user's home that holds projects, logs and preferences. */
    public static final String HOME_DIR = "." + SLUG;
    /** System property that overrides the home folder (used for isolated test runs). */
    public static final String HOME_PROPERTY = SLUG + ".home";
    /** Format id written into JSON exports. */
    public static final String EXPORT_FORMAT = SLUG + "-export";
    /** Format id written into bundle manifests. */
    public static final String BUNDLE_FORMAT = SLUG + "-bundle";
    /** Export formats this build can import. */
    public static final Set<String> IMPORTABLE_EXPORT_FORMATS = Set.of(EXPORT_FORMAT);
    public static final Set<String> IMPORTABLE_BUNDLE_FORMATS = Set.of(BUNDLE_FORMAT);
    /** Optional file extension for bundles (plain .zip works too). */
    public static final String BUNDLE_EXTENSION = "." + SLUG;

    private Product() {}

    public static String version() {
        String v = Product.class.getPackage().getImplementationVersion();
        return v == null ? "dev" : v;
    }
}
