package io.surfaceatlas.extension;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import io.surfaceatlas.ai.HttpTransport;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/** Sends AI connector requests through Burp, so upstream proxy and TLS settings apply. Copies the reply out at once. */
final class BurpTransport implements HttpTransport {
    private final MontoyaApi api;

    BurpTransport(MontoyaApi api) { this.api = api; }

    @Override
    public Response send(String method, String url, Map<String, String> headers, String body, int timeoutMillis) throws IOException {
        URI u;
        try {
            u = URI.create(url);
        } catch (IllegalArgumentException e) {
            throw new IOException("Invalid URL: " + url);
        }
        if (u.getHost() == null || !("http".equals(u.getScheme()) || "https".equals(u.getScheme()))) throw new IOException("Invalid URL: " + url);
        boolean tls = "https".equals(u.getScheme());
        int port = u.getPort() > 0 ? u.getPort() : tls ? 443 : 80;
        String path = (u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath()) + (u.getRawQuery() == null ? "" : "?" + u.getRawQuery());
        io.surfaceatlas.ai.AiTraffic.mark(u.getHost(), port);
        HttpRequest r = HttpRequest.httpRequest().withService(HttpService.httpService(u.getHost(), port, tls)).withMethod(method).withPath(path)
                .withHeader("Host", u.getHost() + (u.getPort() > 0 ? ":" + u.getPort() : ""));
        for (Map.Entry<String, String> h : headers.entrySet()) r = r.withHeader(h.getKey(), h.getValue());
        if (body != null) r = r.withBody(burp.api.montoya.core.ByteArray.byteArray(body.getBytes(StandardCharsets.UTF_8)));
        HttpRequestResponse rr = api.http().sendRequest(r, RequestOptions.requestOptions().withResponseTimeout(timeoutMillis));
        if (rr == null || rr.response() == null) throw new IOException("No response from " + u.getHost() + ":" + port);
        return new Response(rr.response().statusCode(), new String(rr.response().body().getBytes(), StandardCharsets.UTF_8));
    }
}
