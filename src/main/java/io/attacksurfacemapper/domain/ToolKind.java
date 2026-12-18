package io.attacksurfacemapper.domain;

/** Burp tool that produced live traffic. Mirrors Montoya ToolType without depending on it. */
public enum ToolKind {
    PROXY, REPEATER, INTRUDER, SCANNER, TARGET, LOGGER, SEQUENCER, EXTENSIONS, RECORDED_LOGIN, OTHER;

    public String label() {
        return switch (this) {
            case RECORDED_LOGIN -> "Recorded login";
            case OTHER -> "Other";
            default -> name().charAt(0) + name().substring(1).toLowerCase(java.util.Locale.ROOT);
        };
    }

    public static ToolKind fromName(String name) {
        if (name == null) return OTHER;
        return switch (name.toUpperCase(java.util.Locale.ROOT)) {
            case "PROXY" -> PROXY;
            case "REPEATER" -> REPEATER;
            case "INTRUDER" -> INTRUDER;
            case "SCANNER" -> SCANNER;
            case "TARGET" -> TARGET;
            case "LOGGER" -> LOGGER;
            case "SEQUENCER" -> SEQUENCER;
            case "EXTENSIONS" -> EXTENSIONS;
            case "RECORDED_LOGIN_REPLAYER" -> RECORDED_LOGIN;
            default -> OTHER;
        };
    }
}
