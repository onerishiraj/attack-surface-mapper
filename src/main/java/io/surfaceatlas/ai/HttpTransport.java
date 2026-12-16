package io.surfaceatlas.ai;

import java.io.IOException;
import java.util.Map;

/** Minimal HTTP client for AI connectors. Inside Burp it is Burp's own networking (proxy and TLS settings apply). */
public interface HttpTransport {
    record Response(int status, String body) {}

    Response send(String method, String url, Map<String, String> headers, String body, int timeoutMillis) throws IOException;
}
