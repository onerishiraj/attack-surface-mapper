package io.attacksurfacemapper.capture.burp;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.TimingData;
import burp.api.montoya.http.message.HttpMessage;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.domain.HttpWire;
import io.attacksurfacemapper.domain.Origin;
import io.attacksurfacemapper.domain.Provenance;
import io.attacksurfacemapper.domain.RequestData;
import io.attacksurfacemapper.domain.ResponseData;
import io.attacksurfacemapper.domain.ResponseState;

import java.time.Instant;

/** Thin conversion from Montoya message objects to Attack Surface Mapper's Burp-free records, with bounded copying. */
public final class BurpMessages {
    private BurpMessages() {}

    public record Bounded(byte[] raw, long bodyLength) {}

    /** Copies headers plus at most {@code maxBody} body bytes; the full body length is reported separately. */
    public static Bounded bounded(HttpMessage msg, int maxBody) {
        ByteArray all = msg.toByteArray();
        int total = all.length();
        int off = Math.min(Math.max(0, msg.bodyOffset()), total);
        long keep = Math.min((long) total, (long) off + maxBody);
        byte[] raw = keep >= total ? all.getBytes() : all.subArray(0, (int) keep).getBytes();
        return new Bounded(raw, total - off);
    }

    public static Origin origin(HttpService s) {
        return Origin.of(s.secure(), s.host(), s.port());
    }

    public static HttpRecord record(Provenance provenance, HttpService service, HttpRequest req, HttpResponse resp, Instant time,
                                    TimingData timing, String sourceRef, int maxBody) {
        Origin origin = origin(service);
        Bounded rq = bounded(req, maxBody);
        RequestData request = HttpWire.request(origin, rq.raw(), maxBody, time, rq.bodyLength());
        ResponseData response = null;
        if (resp != null) {
            Bounded rs = bounded(resp, maxBody);
            response = HttpWire.response(rs.raw(), maxBody, time, rs.bodyLength());
        }
        HttpRecord r = new HttpRecord(provenance, null, request, response,
                response == null ? ResponseState.NOT_AVAILABLE : ResponseState.RECEIVED, null, sourceRef, null, null);
        if (timing != null && timing.timeBetweenRequestSentAndEndOfResponse() != null) {
            r.duration(timing.timeBetweenRequestSentAndEndOfResponse().toMillis(), "burp-timing");
        }
        return r;
    }
}
