package io.attacksurfacemapper.capture.burp;

import burp.api.montoya.core.ByteArray;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

/** Minimal fakes of Montoya interfaces for tests: each answers the methods in its map, defaults otherwise. */
public final class FakeBurp {
    private FakeBurp() {}

    @SuppressWarnings("unchecked")
    public static <T> T fake(Class<T> type, Map<String, Function<Object[], Object>> methods) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (p, m, args) -> {
            Function<Object[], Object> f = methods.get(m.getName());
            if (f != null) return f.apply(args);
            if (m.getName().equals("toString")) return "Fake" + type.getSimpleName();
            if (m.getName().equals("hashCode")) return System.identityHashCode(p);
            if (m.getName().equals("equals")) return p == args[0];
            Class<?> r = m.getReturnType();
            if (r == boolean.class) return false;
            if (r == int.class || r == long.class || r == short.class) return 0;
            if (r == Optional.class) return Optional.empty();
            return null;
        });
    }

    public static ByteArray bytes(byte[] b) {
        return fake(ByteArray.class, Map.of(
                "length", a -> b.length,
                "getBytes", a -> b.clone(),
                "subArray", a -> bytes(Arrays.copyOfRange(b, (Integer) a[0], (Integer) a[1]))));
    }

    public static burp.api.montoya.http.HttpService service(String host, int port, boolean secure) {
        return fake(burp.api.montoya.http.HttpService.class, Map.of("host", a -> host, "port", a -> port, "secure", a -> secure));
    }

    public static burp.api.montoya.http.message.requests.HttpRequest request(String method, String path, String host) {
        byte[] raw = (method + " " + path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1);
        return fake(burp.api.montoya.http.message.requests.HttpRequest.class, Map.of(
                "toByteArray", a -> bytes(raw), "bodyOffset", a -> raw.length, "path", a -> path, "method", a -> method,
                "body", a -> bytes(new byte[0])));
    }

    public static burp.api.montoya.http.message.responses.HttpResponse response(String body) {
        String head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + body.length() + "\r\n\r\n";
        byte[] raw = (head + body).getBytes(StandardCharsets.ISO_8859_1);
        return fake(burp.api.montoya.http.message.responses.HttpResponse.class, Map.of(
                "toByteArray", a -> bytes(raw), "bodyOffset", a -> head.length(),
                "body", a -> bytes(body.getBytes(StandardCharsets.ISO_8859_1))));
    }
}
