package io.attacksurfacemapper.model;

import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;

/** Operator annotations on a node (endpoint, directory, origin or group). */
public record Annotation(String nodeId, String label, String notes, Set<String> tags, boolean bookmarked, boolean hidden, long updated,
                         Set<String> dismissed) {
    public Annotation {
        tags = tags == null ? Set.of() : Collections.unmodifiableSet(new TreeSet<>(tags));
        notes = notes == null ? "" : notes;
        dismissed = dismissed == null ? Set.of() : Collections.unmodifiableSet(new TreeSet<>(dismissed));
    }

    public Annotation(String nodeId, String label, String notes, Set<String> tags, boolean bookmarked, boolean hidden, long updated) {
        this(nodeId, label, notes, tags, bookmarked, hidden, updated, Set.of());
    }

    public static Annotation empty(String nodeId) {
        return new Annotation(nodeId, null, "", Set.of(), false, false, 0, Set.of());
    }

    public boolean isEmpty() {
        return (label == null || label.isBlank()) && notes.isBlank() && tags.isEmpty() && !bookmarked && !hidden && dismissed.isEmpty();
    }

    public Annotation withLabel(String l) { return new Annotation(nodeId, l, notes, tags, bookmarked, hidden, System.currentTimeMillis(), dismissed); }
    public Annotation withNotes(String n) { return new Annotation(nodeId, label, n, tags, bookmarked, hidden, System.currentTimeMillis(), dismissed); }
    public Annotation withTags(Set<String> t) { return new Annotation(nodeId, label, notes, t, bookmarked, hidden, System.currentTimeMillis(), dismissed); }
    public Annotation withBookmarked(boolean b) { return new Annotation(nodeId, label, notes, tags, b, hidden, System.currentTimeMillis(), dismissed); }
    public Annotation withHidden(boolean h) { return new Annotation(nodeId, label, notes, tags, bookmarked, h, System.currentTimeMillis(), dismissed); }

    /** Scenario rule ids the operator dismissed for this endpoint. */
    public Annotation withDismissed(String ruleId, boolean dismiss) {
        Set<String> d = new TreeSet<>(dismissed);
        if (dismiss) d.add(ruleId);
        else d.remove(ruleId);
        return new Annotation(nodeId, label, notes, tags, bookmarked, hidden, System.currentTimeMillis(), d);
    }
}
