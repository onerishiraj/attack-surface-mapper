package io.attacksurfacemapper.domain;

/** Where an observation or relationship came from. Every node and edge keeps the set of its provenances. */
public enum Provenance {
    LIVE("Live capture"),
    BURP_PROXY_HISTORY("Burp Proxy history"),
    BURP_SITE_MAP("Burp site map"),
    BURP_ISSUE("Burp audit issue"),
    FILE_HAR("HAR file"),
    FILE_BURP_XML("Burp XML export"),
    FILE_URL_LIST("URL list"),
    FILE_CSV("CSV file"),
    FILE_OPENAPI("OpenAPI / Swagger"),
    FILE_SITEMAP_XML("sitemap.xml"),
    MAPPER_IMPORT(io.attacksurfacemapper.Product.NAME + " JSON / bundle"),
    LINK_EXTRACTION("Link in observed response"),
    REDIRECT_LOCATION("Redirect Location header"),
    REFERER_HEADER("Referer header"),
    MANUAL("Manual");

    private final String label;

    Provenance(String label) {
        this.label = label;
    }

    public String label() {
        return label;
    }

    /**
     * Parses a stored provenance name. The product-import constant is named after the product, so a value written by
     * another edition (any other {@code *_IMPORT} name) is read as {@link #MAPPER_IMPORT} instead of failing.
     */
    public static Provenance parse(String name) {
        try {
            return valueOf(name);
        } catch (IllegalArgumentException e) {
            if (name != null && name.endsWith("_IMPORT")) return MAPPER_IMPORT;
            throw e;
        }
    }
}
