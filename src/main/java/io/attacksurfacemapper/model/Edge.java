package io.attacksurfacemapper.model;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import io.attacksurfacemapper.domain.Ids;
import io.attacksurfacemapper.domain.Provenance;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;

/** Relationship between two nodes, aggregated across observations. Guarded by the ProjectModel lock. */
@JsonAutoDetect(fieldVisibility = JsonAutoDetect.Visibility.ANY, getterVisibility = JsonAutoDetect.Visibility.NONE,
        isGetterVisibility = JsonAutoDetect.Visibility.NONE)
public final class Edge {
    public enum State { ACTIVE, HIDDEN, REJECTED }

    static final int MAX_EVIDENCE = 20;

    String id;
    EdgeType type;
    String from;
    String to;
    String qualifier;
    Confidence confidence;
    long count;
    long firstSeen;
    long lastSeen;
    State state = State.ACTIVE;
    boolean promoted;
    String label;
    String note;
    EnumSet<Provenance> provenance = EnumSet.noneOf(Provenance.class);
    List<EvidenceRef> evidence = new ArrayList<>();

    Edge() {}

    public Edge(EdgeType type, String from, String to, String qualifier, Confidence confidence) {
        this.id = idFor(type, from, to, qualifier);
        this.type = type;
        this.from = from;
        this.to = to;
        this.qualifier = qualifier;
        this.confidence = confidence;
    }

    public static String idFor(EdgeType type, String from, String to, String qualifier) {
        return Ids.stable("e", type + "|" + from + "|" + to + "|" + (qualifier == null ? "" : qualifier));
    }

    void observe(long time, EvidenceRef ev, Provenance p) {
        count++;
        if (firstSeen == 0 || time < firstSeen) firstSeen = time;
        if (time > lastSeen) lastSeen = time;
        if (p != null) provenance.add(p);
        if (ev != null) {
            if (evidence.size() >= MAX_EVIDENCE) evidence.remove(evidence.size() > 1 ? 1 : 0); // keep the first, rotate the rest
            evidence.add(ev);
        }
    }

    public String id() { return id; }
    public EdgeType type() { return type; }
    public String from() { return from; }
    public String to() { return to; }
    public String qualifier() { return qualifier; }
    public Confidence confidence() { return promoted ? Confidence.USER : confidence; }
    public long count() { return count; }
    public long firstSeen() { return firstSeen; }
    public long lastSeen() { return lastSeen; }
    public State state() { return state; }
    public boolean promoted() { return promoted; }
    public String label() { return label; }
    public String note() { return note; }
    public EnumSet<Provenance> provenance() { return EnumSet.copyOf(provenance.isEmpty() ? EnumSet.of(Provenance.MANUAL) : provenance); }
    public List<EvidenceRef> evidence() { return List.copyOf(evidence); }
    public boolean heuristic() { return type.heuristic() && !promoted; }
}
