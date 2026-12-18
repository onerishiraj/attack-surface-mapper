package io.attacksurfacemapper.domain;

import io.attacksurfacemapper.util.Bytes;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/** Minimal, lenient HTTP/1.x message parser for raw bytes from Burp or files. Bodies are cut at {@code maxBody}. */
public final class HttpWire {
    private static final byte[] CRLFCRLF = {'\r', '\n', '\r', '\n'};
    private static final byte[] LFLF = {'\n', '\n'};

    private HttpWire() {}

    public record Split(String head, byte[] body, long bodyLength) {}

    public static Split split(byte[] raw, int maxBody) {
        if (raw == null) return new Split("", null, 0);
        int idx = Bytes.indexOf(raw, CRLFCRLF, 0);
        int bodyStart;
        if (idx >= 0) bodyStart = idx + 4;
        else {
            idx = Bytes.indexOf(raw, LFLF, 0);
            bodyStart = idx >= 0 ? idx + 2 : raw.length;
            if (idx < 0) idx = raw.length;
        }
        String head = new String(raw, 0, idx, StandardCharsets.ISO_8859_1);
        long len = raw.length - bodyStart;
        byte[] body = len <= 0 ? null : java.util.Arrays.copyOfRange(raw, bodyStart, bodyStart + (int) Math.min(len, maxBody));
        return new Split(head, body, Math.max(0, len));
    }

    public static RequestData request(Origin origin, byte[] raw, int maxBody, Instant time, long fullBodyLength) {
        Split s = split(raw, maxBody);
        String[] lines = s.head().split("\r?\n");
        String method = "GET", target = "/", version = "HTTP/1.1";
        if (lines.length > 0) {
            String[] rl = lines[0].split(" ", 3);
            if (rl.length >= 1 && !rl[0].isEmpty()) method = rl[0];
            if (rl.length >= 2) target = rl[1];
            if (rl.length >= 3) version = rl[2].strip();
        }
        long bodyLength = fullBodyLength >= 0 ? fullBodyLength : s.bodyLength();
        return new RequestData(origin, method, target, version, headers(lines), s.body(), bodyLength, time);
    }

    public static ResponseData response(byte[] raw, int maxBody, Instant time, long fullBodyLength) {
        Split s = split(raw, maxBody);
        String[] lines = s.head().split("\r?\n");
        int status = 0;
        String reason = "";
        if (lines.length > 0) {
            String[] sl = lines[0].split(" ", 3);
            if (sl.length >= 2) {
                try {
                    status = Integer.parseInt(sl[1].strip());
                } catch (NumberFormatException ignored) {
                    status = 0;
                }
            }
            if (sl.length >= 3) reason = sl[2];
        }
        long bodyLength = fullBodyLength >= 0 ? fullBodyLength : s.bodyLength();
        return new ResponseData(status, reason, headers(lines), s.body(), bodyLength, time);
    }

    private static List<Header> headers(String[] lines) {
        List<Header> out = new ArrayList<>();
        for (int i = 1; i < lines.length && out.size() < 500; i++) {
            String l = lines[i];
            int c = l.indexOf(':', l.startsWith(":") ? 1 : 0);
            if (c <= 0) continue;
            out.add(new Header(l.substring(0, c).strip(), l.substring(c + 1).strip()));
        }
        return out;
    }

    /** Re-serializes a request in HTTP/1.1 wire form (used for HAR/Burp-tool hand-off of stored evidence). */
    public static byte[] toBytes(RequestData r) {
        StringBuilder sb = new StringBuilder();
        sb.append(r.method()).append(' ').append(r.target()).append(' ').append(r.httpVersion() == null ? "HTTP/1.1" : r.httpVersion()).append("\r\n");
        for (Header h : r.headers()) sb.append(h.name()).append(": ").append(h.value()).append("\r\n");
        sb.append("\r\n");
        byte[] head = sb.toString().getBytes(StandardCharsets.ISO_8859_1);
        if (r.body() == null) return head;
        byte[] out = java.util.Arrays.copyOf(head, head.length + r.body().length);
        System.arraycopy(r.body(), 0, out, head.length, r.body().length);
        return out;
    }

    public static byte[] toBytes(ResponseData r) {
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP/1.1 ").append(r.status()).append(' ').append(r.reason() == null ? "" : r.reason()).append("\r\n");
        for (Header h : r.headers()) sb.append(h.name()).append(": ").append(h.value()).append("\r\n");
        sb.append("\r\n");
        byte[] head = sb.toString().getBytes(StandardCharsets.ISO_8859_1);
        if (r.body() == null) return head;
        byte[] out = java.util.Arrays.copyOf(head, head.length + r.body().length);
        System.arraycopy(r.body(), 0, out, head.length, r.body().length);
        return out;
    }
}
