package io.surfaceatlas.ai;

import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Services this extension itself has sent AI requests to. Capture skips extension-originated traffic to them, so
 * prompts and API keys never enter a project even when "Extensions" capture is switched on.
 */
public final class AiTraffic {
    private static final Set<String> OWN = ConcurrentHashMap.newKeySet();

    private AiTraffic() {}

    public static void mark(String host, int port) { OWN.add(key(host, port)); }

    public static boolean isOwn(String host, int port) { return !OWN.isEmpty() && OWN.contains(key(host, port)); }

    private static String key(String host, int port) { return host.toLowerCase(Locale.ROOT) + ":" + port; }
}
