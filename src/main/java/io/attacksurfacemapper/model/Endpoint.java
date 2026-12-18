package io.attacksurfacemapper.model;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import io.attacksurfacemapper.domain.EvidenceLevel;
import io.attacksurfacemapper.domain.Ids;
import io.attacksurfacemapper.domain.Operation;
import io.attacksurfacemapper.domain.Origin;
import io.attacksurfacemapper.domain.ParamObservation;
import io.attacksurfacemapper.domain.Provenance;
import io.attacksurfacemapper.domain.ResourceKind;
import io.attacksurfacemapper.domain.ToolKind;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Aggregate for one endpoint operation: origin + method + route template (+ operation for GraphQL/SOAP/query
 * actions). Compact metadata only; raw messages live in the record store. Guarded by the ProjectModel lock.
 */
@JsonAutoDetect(fieldVisibility = JsonAutoDetect.Visibility.ANY, getterVisibility = JsonAutoDetect.Visibility.NONE,
        isGetterVisibility = JsonAutoDetect.Visibility.NONE)
public final class Endpoint {
    static final int MAX_EXAMPLES = 8;
    static final int MAX_RECENT = 200;
    static final int MAX_FIELDS = 300;
    /** Status key used for "no response observed" in the status distribution. */
    public static final int NO_RESPONSE = -1;

    String id;
    Origin origin;
    String method;
    String template;
    Operation operation;
    ResourceKind resourceKind = ResourceKind.OTHER;
    EvidenceLevel evidence = EvidenceLevel.DECLARED;
    long firstSeen;
    long lastSeen;
    long count;
    long changedSeq;
    TreeMap<Integer, Long> statusCounts = new TreeMap<>();
    Integer lastStatus;
    EnumSet<ToolKind> tools = EnumSet.noneOf(ToolKind.class);
    EnumSet<Provenance> provenance = EnumSet.noneOf(Provenance.class);
    TreeSet<String> contentTypes = new TreeSet<>();
    LinkedHashSet<String> examples = new LinkedHashSet<>();
    LinkedHashMap<String, ParamStats> params = new LinkedHashMap<>();
    TreeSet<String> responseFields = new TreeSet<>();
    TreeSet<String> sessions = new TreeSet<>();
    TreeSet<String> roles = new TreeSet<>();
    /** Status distribution per explicitly attributed role (recording role or operator session label). */
    TreeMap<String, TreeMap<Integer, Long>> roleStatus = new TreeMap<>();
    /** Roles for which a 2xx response looked like a login/error page (needs human interpretation). */
    TreeSet<String> roleLoginLike = new TreeSet<>();
    ArrayDeque<Long> recentRecordIds = new ArrayDeque<>();
    long durationCount;
    long durationSumMs;
    long durationMaxMs;
    String durationSource;
    /** Passive security observations (credentials, cookies, headers, reflection, errors). */
    SecurityFacts security = new SecurityFacts();

    Endpoint() {}

    Endpoint(String id, Origin origin, String method, String template, Operation operation) {
        this.id = id;
        this.origin = origin;
        this.method = method;
        this.template = template;
        this.operation = operation;
    }

    public static String keyOf(Origin origin, String method, String template, Operation op) {
        return origin.key() + " " + method + " " + template + (op == null ? "" : " #" + op.key());
    }

    public static String idFor(Origin origin, String method, String template, Operation op) {
        return Ids.stable("ep", keyOf(origin, method, template, op));
    }

    void observeStatus(Integer status) {
        int k = status == null ? NO_RESPONSE : status;
        statusCounts.merge(k, 1L, Long::sum);
        lastStatus = status;
    }

    void observeRole(String roleId, Integer status, boolean loginLike) {
        if (roleId == null) return;
        roles.add(roleId);
        roleStatus.computeIfAbsent(roleId, k -> new TreeMap<>()).merge(status == null ? NO_RESPONSE : status, 1L, Long::sum);
        if (loginLike) roleLoginLike.add(roleId);
    }

    void observeTime(long time) {
        if (firstSeen == 0 || time < firstSeen) firstSeen = time;
        if (time > lastSeen) lastSeen = time;
    }

    void addExample(String target) {
        if (target == null || examples.contains(target)) return;
        if (examples.size() >= MAX_EXAMPLES) {
            var it = examples.iterator();
            it.next();
            it.remove();
        }
        examples.add(target);
    }

    void observeParams(List<ParamObservation> obs, long time) {
        for (ParamObservation o : obs) {
            ParamStats ps = params.get(o.key());
            if (ps == null) {
                if (params.size() >= 500) continue;
                ps = new ParamStats(o.location(), o.name());
                params.put(o.key(), ps);
            }
            ps.observe(o, time);
        }
    }

    void addRecord(long recordId) {
        if (recordId <= 0) return;
        if (recentRecordIds.size() >= MAX_RECENT) recentRecordIds.removeFirst();
        recentRecordIds.addLast(recordId);
    }

    void addResponseFields(Set<String> fields) {
        for (String f : fields) {
            if (responseFields.size() >= MAX_FIELDS) break;
            responseFields.add(f);
        }
    }

    void observeDuration(Long ms, String source) {
        if (ms == null || ms < 0) return;
        durationCount++;
        durationSumMs += ms;
        durationMaxMs = Math.max(durationMaxMs, ms);
        durationSource = source;
    }

    public String id() { return id; }
    public Origin origin() { return origin; }
    public String method() { return method; }
    public String template() { return template; }
    public Operation operation() { return operation; }
    public ResourceKind resourceKind() { return resourceKind; }
    public EvidenceLevel evidence() { return evidence; }
    public long firstSeen() { return firstSeen; }
    public long lastSeen() { return lastSeen; }
    public long count() { return count; }
    public long changedSeq() { return changedSeq; }
    public Map<Integer, Long> statusCounts() { return Collections.unmodifiableMap(statusCounts); }
    public Integer lastStatus() { return lastStatus; }
    public Set<ToolKind> tools() { return Collections.unmodifiableSet(tools); }
    public Set<Provenance> provenance() { return Collections.unmodifiableSet(provenance); }
    public Set<String> contentTypes() { return Collections.unmodifiableSet(contentTypes); }
    public List<String> examples() { return List.copyOf(examples); }
    public List<ParamStats> params() { return List.copyOf(params.values()); }
    public Set<String> responseFields() { return Collections.unmodifiableSet(responseFields); }
    public Set<String> sessions() { return Collections.unmodifiableSet(sessions); }
    public Set<String> roles() { return Collections.unmodifiableSet(roles); }
    public Map<Integer, Long> roleStatus(String roleId) {
        TreeMap<Integer, Long> m = roleStatus.get(roleId);
        return m == null ? Map.of() : Collections.unmodifiableMap(m);
    }
    public boolean roleLoginLike(String roleId) { return roleLoginLike.contains(roleId); }
    public List<Long> recentRecordIds() { return new ArrayList<>(recentRecordIds); }
    public Long averageDurationMs() { return durationCount == 0 ? null : durationSumMs / durationCount; }
    public long maxDurationMs() { return durationMaxMs; }
    public String durationSource() { return durationSource; }
    /** Mutable: only update under the model write lock (the Ingestor does). */
    public SecurityFacts security() {
        if (security == null) security = new SecurityFacts();
        return security;
    }

    public String key() { return keyOf(origin, method, template, operation); }

    /** Display path including the operation, e.g. "/api/graphql · query getUser". */
    public String displayPath() {
        return operation == null ? template : template + " · " + operation.label();
    }

    public boolean hasNoResponse() { return statusCounts.containsKey(NO_RESPONSE); }

    public boolean stateChanging() {
        return switch (method) {
            case "POST", "PUT", "PATCH", "DELETE" -> true;
            default -> operation != null && operation.label().startsWith("mutation");
        };
    }
}
