package io.attacksurfacemapper.model;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import io.attacksurfacemapper.domain.ParamLocation;
import io.attacksurfacemapper.domain.ParamObservation;

import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;

@JsonAutoDetect(fieldVisibility = JsonAutoDetect.Visibility.ANY, getterVisibility = JsonAutoDetect.Visibility.NONE,
        isGetterVisibility = JsonAutoDetect.Visibility.NONE)
public final class ParamStats {
    static final int MAX_SAMPLES = 3;

    ParamLocation location;
    String name;
    long seen;
    TreeSet<String> types = new TreeSet<>();
    int maxLength;
    boolean sensitive;
    List<String> samples = new ArrayList<>();
    long firstSeen;
    long lastSeen;

    ParamStats() {}

    ParamStats(ParamLocation location, String name) {
        this.location = location;
        this.name = name;
    }

    void observe(ParamObservation o, long time) {
        seen++;
        if (types.size() < 8) types.add(o.type());
        maxLength = Math.max(maxLength, o.length());
        sensitive |= o.sensitive();
        if (sensitive) samples.clear();
        else if (o.sample() != null && samples.size() < MAX_SAMPLES && !samples.contains(o.sample())) samples.add(o.sample());
        if (firstSeen == 0) firstSeen = time;
        lastSeen = Math.max(lastSeen, time);
    }

    public ParamLocation location() { return location; }
    public String name() { return name; }
    public long seen() { return seen; }
    public List<String> types() { return List.copyOf(types); }
    public int maxLength() { return maxLength; }
    public boolean sensitive() { return sensitive; }
    public List<String> samples() { return List.copyOf(samples); }
    public long firstSeen() { return firstSeen; }
    public long lastSeen() { return lastSeen; }
    public String key() { return location + ":" + name; }
}
