package io.attacksurfacemapper.assessment;

import io.attacksurfacemapper.domain.Ids;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.ProjectModel;
import io.attacksurfacemapper.model.Snapshot;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/** Frozen copies of the map and comparisons between them (or against the live map). */
public final class Snapshots {
    public enum Change { ADDED, REMOVED, CHANGED, UNCHANGED }

    public record EntryDiff(String key, Change change, Snapshot.Entry before, Snapshot.Entry after, List<String> details) {}

    public record Diff(String baseName, String targetName, Map<String, EntryDiff> entries, boolean normalizationDiffers) {
        public long count(Change c) {
            return entries.values().stream().filter(e -> e.change() == c).count();
        }
    }

    private Snapshots() {}

    /** Captures the current map. Must run inside model.read() (or write). */
    public static Snapshot capture(ProjectModel m, String name, String environment, String scope, String normalizationFingerprint) {
        List<Snapshot.Entry> entries = new ArrayList<>();
        Set<String> roles = new TreeSet<>();
        for (Endpoint e : m.endpoints()) {
            roles.addAll(e.roles());
            Set<String> params = new TreeSet<>();
            e.params().forEach(p -> params.add(p.key()));
            entries.add(new Snapshot.Entry(e.id(), e.key(), e.origin().label(), e.method(), e.displayPath(),
                    new TreeSet<>(e.statusCounts().keySet()), params, new TreeSet<>(e.contentTypes()), new TreeSet<>(e.responseFields()),
                    e.count(), e.evidence().name()));
        }
        entries.sort(java.util.Comparator.comparing(Snapshot.Entry::key));
        return new Snapshot(Ids.random("snap"), name, System.currentTimeMillis(), environment, scope, roles, normalizationFingerprint, entries);
    }

    public static Diff diff(Snapshot base, Snapshot target) {
        Map<String, Snapshot.Entry> a = index(base), b = index(target);
        Map<String, EntryDiff> out = new LinkedHashMap<>();
        Set<String> keys = new TreeSet<>(a.keySet());
        keys.addAll(b.keySet());
        for (String k : keys) {
            Snapshot.Entry x = a.get(k), y = b.get(k);
            if (x == null) out.put(k, new EntryDiff(k, Change.ADDED, null, y, List.of("new endpoint")));
            else if (y == null) out.put(k, new EntryDiff(k, Change.REMOVED, x, null, List.of("not present")));
            else {
                List<String> d = new ArrayList<>();
                setDiff("status", x.statuses(), y.statuses(), d);
                setDiff("parameter", x.params(), y.params(), d);
                setDiff("content type", x.contentTypes(), y.contentTypes(), d);
                setDiff("response field", x.responseFields(), y.responseFields(), d);
                if (!x.evidence().equals(y.evidence())) d.add("evidence " + x.evidence().toLowerCase() + " → " + y.evidence().toLowerCase());
                out.put(k, new EntryDiff(k, d.isEmpty() ? Change.UNCHANGED : Change.CHANGED, x, y, d));
            }
        }
        boolean normDiff = base.normalizationFingerprint() != null && target.normalizationFingerprint() != null
                && !base.normalizationFingerprint().equals(target.normalizationFingerprint());
        return new Diff(base.name(), target.name(), out, normDiff);
    }

    private static Map<String, Snapshot.Entry> index(Snapshot s) {
        Map<String, Snapshot.Entry> m = new LinkedHashMap<>();
        for (Snapshot.Entry e : s.endpoints()) m.put(e.key(), e);
        return m;
    }

    private static <T> void setDiff(String what, Set<T> before, Set<T> after, List<String> out) {
        Set<T> added = new TreeSet<>(after), removed = new TreeSet<>(before);
        added.removeAll(before);
        removed.removeAll(after);
        if (!added.isEmpty()) out.add("+" + what + (added.size() > 1 ? "s " : " ") + fmt(added));
        if (!removed.isEmpty()) out.add("−" + what + (removed.size() > 1 ? "s " : " ") + fmt(removed));
    }

    private static String fmt(Set<?> s) {
        List<String> l = new ArrayList<>();
        for (Object o : s) l.add(Integer.valueOf(-1).equals(o) ? "no response" : String.valueOf(o));
        return l.size() > 6 ? String.join(", ", l.subList(0, 6)) + " …" : String.join(", ", l);
    }

    /** Keys of endpoints currently in the model, for mapping diffs back to live endpoints. */
    public static Set<String> liveKeys(ProjectModel m) {
        Set<String> s = new HashSet<>();
        for (Endpoint e : m.endpoints()) s.add(e.key());
        return s;
    }
}
