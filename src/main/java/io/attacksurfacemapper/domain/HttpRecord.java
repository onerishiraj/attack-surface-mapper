package io.attacksurfacemapper.domain;

/**
 * One observed (or imported) HTTP exchange. Immutable except for the fields filled in when a pending request's
 * response is correlated. Duration is only set when actually known: {@code durationSource} says from where.
 */
public final class HttpRecord {
    public final Provenance provenance;
    public final ToolKind tool;
    public final RequestData request;
    public final Integer burpMessageId;
    public final String sourceRef;
    public final String session;
    public final String roleId;

    private volatile long id;
    private volatile ResponseData response;
    private volatile ResponseState state;
    private volatile Long durationMs;
    private volatile String durationSource;
    private volatile String recordingId;
    private volatile String endpointId;

    public HttpRecord(Provenance provenance, ToolKind tool, RequestData request, ResponseData response, ResponseState state,
                      Integer burpMessageId, String sourceRef, String session, String roleId) {
        this.provenance = provenance;
        this.tool = tool;
        this.request = request;
        this.response = response;
        this.state = state;
        this.burpMessageId = burpMessageId;
        this.sourceRef = sourceRef;
        this.session = session;
        this.roleId = roleId;
    }

    public long id() { return id; }
    public void assignId(long id) { this.id = id; }
    public ResponseData response() { return response; }
    public ResponseState state() { return state; }
    public Long durationMs() { return durationMs; }
    public String durationSource() { return durationSource; }
    public String recordingId() { return recordingId; }
    public void recordingId(String id) { this.recordingId = id; }
    public String endpointId() { return endpointId; }
    public void endpointId(String id) { this.endpointId = id; }

    public void complete(ResponseData response, Long durationMs, String durationSource) {
        this.response = response;
        this.state = response == null ? ResponseState.NO_RESPONSE : ResponseState.RECEIVED;
        this.durationMs = durationMs;
        this.durationSource = durationSource;
    }

    public void markNoResponse() {
        this.state = ResponseState.NO_RESPONSE;
    }

    public void duration(Long ms, String source) {
        this.durationMs = ms;
        this.durationSource = source;
    }

    public Integer status() {
        ResponseData r = response;
        return r == null ? null : r.status();
    }

    public java.time.Instant time() {
        return request.time();
    }

    /** Content fingerprint used to recognise the same exchange arriving from two sources (live + history). */
    public String fingerprint() {
        StringBuilder sb = new StringBuilder(256);
        sb.append(request.origin().key()).append(' ').append(request.method()).append(' ').append(request.target())
                .append('|').append(request.bodyLength()).append('|');
        if (request.body() != null) sb.append(Ids.hex(request.body(), 8));
        ResponseData r = response;
        if (r != null) {
            sb.append('|').append(r.status()).append('|').append(r.bodyLength()).append('|');
            if (r.body() != null) sb.append(Ids.hex(r.body(), 8));
        }
        return Ids.hex(sb.toString(), 10);
    }
}
