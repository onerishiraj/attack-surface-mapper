package io.attacksurfacemapper.domain;

/** One parameter seen in one request. {@code sample} is null for sensitive names and when samples are disabled. */
public record ParamObservation(ParamLocation location, String name, String type, int length, boolean sensitive, String sample) {
    public String key() {
        return location + ":" + name;
    }
}
