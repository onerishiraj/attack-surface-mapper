package io.attacksurfacemapper.export;

import java.util.ArrayList;
import java.util.List;

/** One HTTP exchange as exported. Bodies are text when valid UTF-8, otherwise base64 (full-fidelity only). */
public final class ExportRecord {
    public record H(String name, String value) {}

    public long id;
    public String endpointId;
    public long time;
    public String provenance;
    public String tool;
    public String session;
    public String role;
    public String recording;
    public String state;
    public Long durationMs;
    public String method;
    public String url;
    public String httpVersion;
    public List<H> requestHeaders = new ArrayList<>();
    public String requestBody;
    public String requestBodyEncoding; // "text", "base64" or null
    public long requestBodyLength;
    public Integer status;
    public String reason;
    public List<H> responseHeaders = new ArrayList<>();
    public String responseBody;
    public String responseBodyEncoding;
    public long responseBodyLength;
    public String note; // e.g. "binary body omitted"

    public String header(List<H> hs, String name) {
        for (H h : hs) if (h.name().equalsIgnoreCase(name)) return h.value();
        return null;
    }
}
