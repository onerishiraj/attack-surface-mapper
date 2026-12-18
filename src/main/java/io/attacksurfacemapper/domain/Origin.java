package io.attacksurfacemapper.domain;

import java.util.Locale;

/** Scheme + lower-cased host + effective port. Different ports or schemes on one host are different origins. */
public record Origin(String scheme, String host, int port) implements Comparable<Origin> {
    public Origin {
        scheme = scheme == null ? "http" : scheme.toLowerCase(Locale.ROOT);
        host = host == null ? "" : host.toLowerCase(Locale.ROOT);
        if (port <= 0) port = defaultPort(scheme);
    }

    public static Origin of(String scheme, String host, int port) {
        return new Origin(scheme, host, port);
    }

    public static Origin of(boolean secure, String host, int port) {
        return new Origin(secure ? "https" : "http", host, port);
    }

    public static int defaultPort(String scheme) {
        return switch (scheme == null ? "" : scheme.toLowerCase(Locale.ROOT)) {
            case "https", "wss" -> 443;
            default -> 80;
        };
    }

    public boolean isDefaultPort() {
        return port == defaultPort(scheme);
    }

    /** Canonical key, always with explicit port so https://h and https://h:443 are one origin. */
    public String key() {
        return scheme + "://" + host + ":" + port;
    }

    /** Human label: port omitted when it is the scheme default. */
    public String label() {
        return scheme + "://" + host + (isDefaultPort() ? "" : ":" + port);
    }

    @Override
    public int compareTo(Origin o) {
        int c = host.compareTo(o.host);
        if (c != 0) return c;
        c = scheme.compareTo(o.scheme);
        return c != 0 ? c : Integer.compare(port, o.port);
    }

    @Override
    public String toString() {
        return label();
    }
}
