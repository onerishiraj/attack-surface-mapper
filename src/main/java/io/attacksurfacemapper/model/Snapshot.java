package io.attacksurfacemapper.model;

import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;

/** Frozen, comparable copy of endpoint identity and metadata at one point in time. Sets are sorted for stable output. */
public record Snapshot(String id, String name, long created, String environment, String scope, Set<String> roles,
                       String normalizationFingerprint, List<Entry> endpoints) {
    public record Entry(String endpointId, String key, String origin, String method, String path, Set<Integer> statuses,
                        Set<String> params, Set<String> contentTypes, Set<String> responseFields, long count,
                        String evidence) {
        public Entry {
            statuses = sorted(statuses);
            params = sorted(params);
            contentTypes = sorted(contentTypes);
            responseFields = sorted(responseFields);
        }
    }

    public Snapshot {
        roles = sorted(roles);
        endpoints = endpoints == null ? List.of() : List.copyOf(endpoints);
    }

    static <T extends Comparable<T>> SortedSet<T> sorted(Set<T> s) {
        return Collections.unmodifiableSortedSet(s == null ? new TreeSet<>() : new TreeSet<>(s));
    }
}
