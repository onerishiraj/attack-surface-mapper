package io.attacksurfacemapper.fixture;

import io.attacksurfacemapper.domain.HttpRecord;
import io.attacksurfacemapper.domain.Origin;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/** Deterministic synthetic application maps of a given size (fake hosts and paths) for scale tests and benchmarks. */
public final class Synthetic {
    private static final String[] AREAS = {"account", "admin", "billing", "orders", "catalog", "search", "files", "reports",
            "settings", "messages", "teams", "projects", "audit", "integrations", "support", "analytics"};
    private static final String[] NOUNS = {"items", "users", "invoices", "documents", "comments", "tags", "events", "tasks",
            "rules", "exports", "keys", "sessions", "groups", "notes", "metrics", "jobs"};
    private static final String[] VERBS = {"list", "detail", "history", "summary", "preview", "status", "config", "stats"};
    private static final String[] METHODS = {"GET", "GET", "GET", "POST", "PUT", "PATCH", "DELETE"};

    private Synthetic() {}

    /** About {@code endpoints} distinct endpoints across a few origins, each observed once (plus links). */
    public static List<HttpRecord> app(int endpoints, long seed) {
        Random r = new Random(seed);
        List<HttpRecord> out = new ArrayList<>(endpoints);
        int origins = Math.max(1, Math.min(8, endpoints / 2000 + 1));
        java.util.Set<String> seen = new java.util.HashSet<>();
        int i = 0;
        while (out.size() < endpoints) {
            Origin o = Origin.of("https", "svc" + (i % origins) + ".acme.test", 443);
            String area = AREAS[r.nextInt(AREAS.length)];
            String noun = NOUNS[r.nextInt(NOUNS.length)] + (r.nextInt(6) == 0 ? "" : String.valueOf(r.nextInt(Math.max(1, endpoints / 400))));
            String verb = VERBS[r.nextInt(VERBS.length)];
            String method = METHODS[r.nextInt(METHODS.length)];
            String path = "/api/v" + (1 + r.nextInt(2)) + "/" + area + "/" + noun + (r.nextBoolean() ? "/" + (1000 + r.nextInt(9000)) : "") + "/" + verb;
            i++;
            String key = o.key() + method + path.replaceAll("/\\d+", "/{id}");
            if (!seen.add(key)) continue;
            Fx.B b = Fx.req(method, path).origin(o).at(i * 10L).status(r.nextInt(20) == 0 ? 500 : 200);
            if (!method.equals("GET")) b.body("application/json", "{\"name\":\"x\",\"count\":" + i + "}");
            out.add(b.build());
        }
        return out;
    }
}
