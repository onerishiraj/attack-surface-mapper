package io.attacksurfacemapper.model;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * User-started workflow recording. Steps are in arrival order. Burp does not expose browser tab identity, so
 * steps arriving within the concurrency window are flagged as possibly parallel rather than silently chained.
 */
public final class Recording {
    public enum State { RECORDING, PAUSED, STOPPED }

    public record Step(long recordId, String endpointId, long time, boolean concurrent) {}

    public static final int MAX_STEPS = 5000;

    public String id;
    public String name;
    public String roleId;
    public String session;
    public long started;
    public long stopped;
    public State state = State.RECORDING;
    public Set<String> origins = Set.of();
    public long concurrencyWindowMs = 300;
    public List<Step> steps = new ArrayList<>();

    public Recording() {}

    public Recording(String id, String name, String roleId, String session, long started) {
        this.id = id;
        this.name = name;
        this.roleId = roleId;
        this.session = session;
        this.started = started;
    }

    public boolean accepts(String originKey) {
        return state == State.RECORDING && (origins.isEmpty() || origins.contains(originKey));
    }
}
