package io.attacksurfacemapper.domain;

import java.time.Instant;
import java.util.List;

/** Request side of an observation. {@code body} may be truncated; {@code bodyLength} is the original size. */
public record RequestData(Origin origin, String method, String target, String httpVersion, List<Header> headers,
                          byte[] body, long bodyLength, Instant time) {
    public RequestData {
        method = method == null ? "GET" : method.toUpperCase(java.util.Locale.ROOT);
        headers = headers == null ? List.of() : List.copyOf(headers);
    }

    public UrlParts url() {
        return UrlParts.parseTarget(target);
    }

    public String header(String name) {
        return Header.first(headers, name);
    }

    public String fullUrl() {
        return origin.label() + url().target();
    }

    public boolean bodyTruncated() {
        return body != null && body.length < bodyLength;
    }
}
