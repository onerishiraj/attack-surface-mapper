package io.attacksurfacemapper.domain;

import java.util.Locale;
import java.util.Set;

/** Coarse resource category used by the resource policy and the "APIs only" / "pages only" presets. */
public enum ResourceKind {
    API, PAGE, SCRIPT, SOURCE_MAP, STYLE, IMAGE, FONT, MEDIA, DOCUMENT, OTHER;

    public String label() {
        return switch (this) {
            case API -> "API";
            case PAGE -> "Page";
            case SCRIPT -> "Script";
            case SOURCE_MAP -> "Source map";
            case STYLE -> "Style";
            case IMAGE -> "Image";
            case FONT -> "Font";
            case MEDIA -> "Media";
            case DOCUMENT -> "Document";
            default -> "Other";
        };
    }

    private static final Set<String> IMAGE_EXT = Set.of("png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "avif", "tif", "tiff");
    private static final Set<String> FONT_EXT = Set.of("woff", "woff2", "ttf", "otf", "eot");
    private static final Set<String> MEDIA_EXT = Set.of("mp4", "webm", "mp3", "ogg", "wav", "m4a", "mov", "avi");
    private static final Set<String> DOC_EXT = Set.of("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip", "gz", "tar", "csv", "txt");

    /** Static assets are hidden from the default graph (observations are kept per resource policy). */
    public boolean isStatic() {
        return switch (this) {
            case STYLE, IMAGE, FONT, MEDIA -> true;
            default -> false;
        };
    }

    public boolean isScriptLike() {
        return this == SCRIPT || this == SOURCE_MAP;
    }

    public static String extension(String path) {
        if (path == null) return "";
        int q = path.indexOf('?');
        String p = q >= 0 ? path.substring(0, q) : path;
        int slash = p.lastIndexOf('/');
        int dot = p.lastIndexOf('.');
        return dot > slash && dot < p.length() - 1 ? p.substring(dot + 1).toLowerCase(Locale.ROOT) : "";
    }

    /**
     * Classifies from path extension first (cheap and stable across responses), then response content type,
     * then request hints. Content type may be null when no response was observed.
     */
    public static ResourceKind classify(String path, String responseContentType, String requestContentType, String accept) {
        String ext = extension(path);
        if (ext.equals("map")) return SOURCE_MAP;
        if (ext.equals("js") || ext.equals("mjs")) return SCRIPT;
        if (ext.equals("css")) return STYLE;
        if (IMAGE_EXT.contains(ext)) return IMAGE;
        if (FONT_EXT.contains(ext)) return FONT;
        if (MEDIA_EXT.contains(ext)) return MEDIA;
        if (DOC_EXT.contains(ext)) return DOCUMENT;
        String ct = responseContentType == null ? "" : responseContentType.toLowerCase(Locale.ROOT);
        if (ct.contains("json") || ct.contains("graphql") || ct.contains("protobuf") || ct.contains("grpc")
                || ct.contains("x-ndjson") || ct.contains("event-stream")) return API;
        if (ct.contains("xml") && !ct.contains("xhtml") && !ct.contains("svg")) return API;
        if (ct.contains("javascript") || ct.contains("ecmascript")) return SCRIPT;
        if (ct.contains("text/css")) return STYLE;
        if (ct.startsWith("image/")) return IMAGE;
        if (ct.startsWith("font/")) return FONT;
        if (ct.startsWith("audio/") || ct.startsWith("video/")) return MEDIA;
        if (ct.contains("html")) return PAGE;
        if (ct.contains("pdf") || ct.contains("octet-stream") || ct.contains("msword") || ct.contains("officedocument")) return DOCUMENT;
        String rct = requestContentType == null ? "" : requestContentType.toLowerCase(Locale.ROOT);
        if (rct.contains("json") || rct.contains("xml") || rct.contains("graphql")) return API;
        String acc = accept == null ? "" : accept.toLowerCase(Locale.ROOT);
        if (acc.startsWith("application/json")) return API;
        if (acc.startsWith("text/html")) return PAGE;
        if (ext.isEmpty() || ext.equals("html") || ext.equals("htm") || ext.equals("php") || ext.equals("aspx")
                || ext.equals("jsp") || ext.equals("do")) return ct.isEmpty() ? OTHER : PAGE;
        return OTHER;
    }
}
