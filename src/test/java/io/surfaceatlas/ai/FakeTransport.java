package io.surfaceatlas.ai;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/** Records requests and answers them from a function; never touches the network. */
public final class FakeTransport implements HttpTransport {
    public record Sent(String method, String url, Map<String, String> headers, String body) {}

    public final List<Sent> sent = new ArrayList<>();
    private final Function<Sent, Response> reply;

    public FakeTransport(Function<Sent, Response> reply) { this.reply = reply; }

    @Override
    public Response send(String method, String url, Map<String, String> headers, String body, int timeoutMillis) throws java.io.IOException {
        Sent s = new Sent(method, url, new LinkedHashMap<>(headers), body);
        sent.add(s);
        Response r = reply.apply(s);
        if (r == null) throw new java.io.IOException("Connection refused");
        return r;
    }
}
