package io.attacksurfacemapper.domain;

import java.time.Instant;
import java.util.List;

public record ResponseData(int status, String reason, List<Header> headers, byte[] body, long bodyLength, Instant time) {
    public ResponseData {
        headers = headers == null ? List.of() : List.copyOf(headers);
    }

    public String header(String name) {
        return Header.first(headers, name);
    }

    public String contentType() {
        return header("Content-Type");
    }

    public boolean bodyTruncated() {
        return body != null && body.length < bodyLength;
    }
}
