package io.attacksurfacemapper.assessment;

import io.attacksurfacemapper.graph.EndpointFilter;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.ProjectModel;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.StringJoiner;

/**
 * Endpoint × role table built only from explicitly attributed observations (recording roles or operator session
 * roles). It describes what each role was observed to receive; it never concludes that access control is broken.
 */
public final class AccessMatrix {
    public enum Signal { NOT_OBSERVED, ALLOWED, DENIED, REDIRECTED, MIXED, LOGIN_LIKE, ERROR, NO_RESPONSE }

    public record Cell(Signal signal, String text, Map<Integer, Long> statuses, TestStatus authzTest) {}

    public record Row(String endpointId, String method, String origin, String path, boolean stateChanging, Map<String, Cell> cells,
                      boolean rolesDiffer) {}

    public record Result(List<String> roleIds, List<String> roleNames, List<Row> rows) {}

    private AccessMatrix() {}

    /** Must run inside model.read(). */
    public static Result build(ProjectModel m, EndpointFilter f) {
        List<String> ids = new ArrayList<>(), names = new ArrayList<>();
        m.roles().forEach(r -> {
            ids.add(r.id());
            names.add(r.name());
        });
        List<Row> rows = new ArrayList<>();
        for (Endpoint e : m.endpoints()) {
            if (!f.matches(m, e)) continue;
            Map<String, Cell> cells = new LinkedHashMap<>();
            java.util.Set<Signal> seen = java.util.EnumSet.noneOf(Signal.class);
            for (String rid : ids) {
                Map<Integer, Long> st = e.roleStatus(rid);
                TestResult t = m.test(TestResult.key(e.id(), rid, "authz"));
                Signal s = signal(st, e.roleLoginLike(rid));
                cells.put(rid, new Cell(s, text(st, e.roleLoginLike(rid)), st, t == null ? null : t.status()));
                if (s != Signal.NOT_OBSERVED) seen.add(s);
            }
            rows.add(new Row(e.id(), e.method(), e.origin().label(), e.displayPath(), e.stateChanging(), cells, seen.size() > 1));
        }
        rows.sort(java.util.Comparator.comparing(Row::origin).thenComparing(Row::path).thenComparing(Row::method));
        return new Result(ids, names, rows);
    }

    static Signal signal(Map<Integer, Long> st, boolean loginLike) {
        if (st.isEmpty()) return Signal.NOT_OBSERVED;
        if (loginLike) return Signal.LOGIN_LIKE;
        boolean ok = false, denied = false, redirect = false, error = false, none = false;
        for (int s : st.keySet()) {
            if (s == -1) none = true;
            else if (s < 300) ok = true;
            else if (s < 400) redirect = true;
            else if (s == 401 || s == 403 || s == 404 || s == 405) denied = true;
            else error = true;
        }
        int kinds = (ok ? 1 : 0) + (denied ? 1 : 0) + (redirect ? 1 : 0) + (error ? 1 : 0);
        if (kinds > 1) return Signal.MIXED;
        if (ok) return Signal.ALLOWED;
        if (denied) return Signal.DENIED;
        if (redirect) return Signal.REDIRECTED;
        if (error) return Signal.ERROR;
        return none ? Signal.NO_RESPONSE : Signal.NOT_OBSERVED;
    }

    static String text(Map<Integer, Long> st, boolean loginLike) {
        if (st.isEmpty()) return "not observed";
        StringJoiner j = new StringJoiner(" ");
        st.forEach((s, n) -> j.add((s == -1 ? "none" : String.valueOf(s)) + (n > 1 ? "×" + n : "")));
        return j + (loginLike ? " (login page?)" : "");
    }
}
