package io.attacksurfacemapper.model;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Functional group (Identity, Room management, …). Membership is SUGGESTED by rules or CONFIRMED by the
 * operator; REJECTED memberships stop a rule from re-suggesting the endpoint. Endpoints may be in several groups.
 */
public final class FunctionGroup {
    public enum MemberStatus { SUGGESTED, CONFIRMED, REJECTED }

    public record Member(MemberStatus status, String reason, long updated) {}

    public record Rule(String id, Kind kind, String pattern, boolean enabled) {
        public enum Kind { PATH_REGEX, PATH_SEGMENT, METHOD, CONTENT_TYPE, OPERATION_REGEX, RESOURCE_KIND }
    }

    public String id;
    public String name;
    public int order;
    public int color;
    public String description = "";
    public List<Rule> rules = new ArrayList<>();
    public Map<String, Member> members = new LinkedHashMap<>();

    public FunctionGroup() {}

    public FunctionGroup(String id, String name, int order, int color) {
        this.id = id;
        this.name = name;
        this.order = order;
        this.color = color;
    }

    public boolean contains(String endpointId) {
        Member m = members.get(endpointId);
        return m != null && m.status() != MemberStatus.REJECTED;
    }

    public FunctionGroup copy() {
        FunctionGroup g = new FunctionGroup(id, name, order, color);
        g.description = description;
        g.rules = new ArrayList<>(rules);
        g.members = new LinkedHashMap<>(members);
        return g;
    }
}
