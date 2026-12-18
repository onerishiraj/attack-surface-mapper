package io.attacksurfacemapper.graph;

import io.attacksurfacemapper.assessment.TestResult;
import io.attacksurfacemapper.assessment.TestStatus;
import io.attacksurfacemapper.domain.EvidenceLevel;
import io.attacksurfacemapper.domain.ParamLocation;
import io.attacksurfacemapper.domain.Provenance;
import io.attacksurfacemapper.domain.ResourceKind;
import io.attacksurfacemapper.domain.ToolKind;
import io.attacksurfacemapper.model.Annotation;
import io.attacksurfacemapper.model.Endpoint;
import io.attacksurfacemapper.model.FunctionGroup;
import io.attacksurfacemapper.model.ProjectModel;

import java.util.EnumSet;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Endpoint filter. Values inside one category are OR-ed, categories are AND-ed. An empty category means "any".
 * Must be evaluated inside {@code model.read()}. Each window owns its own filter instance.
 */
public final class EndpointFilter {
    public enum StatusClass { S2XX, S3XX, S4XX, S5XX, NONE }

    public enum StatusMode { CURRENT, ANY_OBSERVED }

    public enum TestFilter { ANY, UNTESTED, IN_PROGRESS, TESTED, HAS_FINDING, NEEDS_RETEST }

    public enum Preset {
        ALL("All endpoints"), APIS("APIs only"), PAGES("Pages only"), AUTH("Authentication"), STATE_CHANGING("State-changing"),
        UNTESTED("Untested"), RECENT("Recently changed"), REFERENCES("Discovered references"), FAILED("Failed / no response"),
        RESOURCES("JavaScript & resources");

        private final String label;

        Preset(String label) { this.label = label; }

        public String label() { return label; }

        @Override
        public String toString() { return label; }
    }

    public String text = "";
    public Set<String> methods = new HashSet<>();
    public Set<StatusClass> statuses = EnumSet.noneOf(StatusClass.class);
    public StatusMode statusMode = StatusMode.ANY_OBSERVED;
    public Set<ResourceKind> kinds = EnumSet.noneOf(ResourceKind.class);
    public boolean hideStatic = true;
    public boolean hideScripts = true;
    public Set<EvidenceLevel> evidence = EnumSet.noneOf(EvidenceLevel.class);
    public Set<String> origins = new HashSet<>();
    public Set<Provenance> provenance = EnumSet.noneOf(Provenance.class);
    public Set<ToolKind> tools = EnumSet.noneOf(ToolKind.class);
    public Set<String> roles = new HashSet<>();
    public Set<String> sessions = new HashSet<>();
    public Set<String> groups = new HashSet<>();
    public Set<String> tags = new HashSet<>();
    public Set<ParamLocation> paramLocations = EnumSet.noneOf(ParamLocation.class);
    public String paramName = "";
    public boolean bookmarkedOnly;
    public boolean notesOnly;
    public boolean stateChangingOnly;
    public boolean showHidden;
    public TestFilter test = TestFilter.ANY;
    public long changedSinceSeq;
    public Preset preset = Preset.ALL;

    public EndpointFilter copy() {
        EndpointFilter f = new EndpointFilter();
        f.text = text;
        f.methods = new HashSet<>(methods);
        f.statuses = statuses.isEmpty() ? EnumSet.noneOf(StatusClass.class) : EnumSet.copyOf(statuses);
        f.statusMode = statusMode;
        f.kinds = kinds.isEmpty() ? EnumSet.noneOf(ResourceKind.class) : EnumSet.copyOf(kinds);
        f.hideStatic = hideStatic;
        f.hideScripts = hideScripts;
        f.evidence = evidence.isEmpty() ? EnumSet.noneOf(EvidenceLevel.class) : EnumSet.copyOf(evidence);
        f.origins = new HashSet<>(origins);
        f.provenance = provenance.isEmpty() ? EnumSet.noneOf(Provenance.class) : EnumSet.copyOf(provenance);
        f.tools = tools.isEmpty() ? EnumSet.noneOf(ToolKind.class) : EnumSet.copyOf(tools);
        f.roles = new HashSet<>(roles);
        f.sessions = new HashSet<>(sessions);
        f.groups = new HashSet<>(groups);
        f.tags = new HashSet<>(tags);
        f.paramLocations = paramLocations.isEmpty() ? EnumSet.noneOf(ParamLocation.class) : EnumSet.copyOf(paramLocations);
        f.paramName = paramName;
        f.bookmarkedOnly = bookmarkedOnly;
        f.notesOnly = notesOnly;
        f.stateChangingOnly = stateChangingOnly;
        f.showHidden = showHidden;
        f.test = test;
        f.changedSinceSeq = changedSinceSeq;
        f.preset = preset;
        return f;
    }

    /** Applies a quick preset on top of a cleared filter. */
    public void applyPreset(Preset p, long currentSeq) {
        EndpointFilter clean = new EndpointFilter();
        clean.text = text;
        clean.origins = origins;
        copyFrom(clean);
        preset = p;
        switch (p) {
            case APIS -> kinds.add(ResourceKind.API);
            case PAGES -> kinds.add(ResourceKind.PAGE);
            case AUTH -> groups.add("grp-identity");
            case STATE_CHANGING -> stateChangingOnly = true;
            case UNTESTED -> test = TestFilter.UNTESTED;
            case RECENT -> changedSinceSeq = Math.max(0, currentSeq - 500);
            case REFERENCES -> evidence.addAll(EnumSet.of(EvidenceLevel.REFERENCED, EvidenceLevel.DECLARED));
            case FAILED -> {
                statuses.addAll(EnumSet.of(StatusClass.S5XX, StatusClass.NONE));
                statusMode = StatusMode.ANY_OBSERVED;
            }
            case RESOURCES -> {
                hideStatic = false;
                hideScripts = false;
                kinds.addAll(EnumSet.of(ResourceKind.SCRIPT, ResourceKind.SOURCE_MAP, ResourceKind.STYLE, ResourceKind.IMAGE,
                        ResourceKind.FONT, ResourceKind.MEDIA, ResourceKind.DOCUMENT));
            }
            default -> { }
        }
    }

    private void copyFrom(EndpointFilter o) {
        EndpointFilter c = o.copy();
        text = c.text; methods = c.methods; statuses = c.statuses; statusMode = c.statusMode; kinds = c.kinds;
        hideStatic = c.hideStatic; hideScripts = c.hideScripts; evidence = c.evidence; origins = c.origins;
        provenance = c.provenance; tools = c.tools; roles = c.roles; sessions = c.sessions; groups = c.groups; tags = c.tags;
        paramLocations = c.paramLocations; paramName = c.paramName; bookmarkedOnly = c.bookmarkedOnly; notesOnly = c.notesOnly;
        stateChangingOnly = c.stateChangingOnly; showHidden = c.showHidden; test = c.test; changedSinceSeq = c.changedSinceSeq;
        preset = c.preset;
    }

    public boolean isDefault() {
        return text.isBlank() && methods.isEmpty() && statuses.isEmpty() && kinds.isEmpty() && hideStatic && hideScripts
                && evidence.isEmpty() && origins.isEmpty() && provenance.isEmpty() && tools.isEmpty() && roles.isEmpty()
                && sessions.isEmpty() && groups.isEmpty() && tags.isEmpty() && paramLocations.isEmpty() && paramName.isBlank()
                && !bookmarkedOnly && !notesOnly && !stateChangingOnly && !showHidden && test == TestFilter.ANY && changedSinceSeq == 0;
    }

    /** Number of active criteria (shown on the Filters button). */
    public int activeCount() {
        int n = 0;
        if (!text.isBlank()) n++;
        if (!methods.isEmpty()) n++;
        if (!statuses.isEmpty()) n++;
        if (!kinds.isEmpty()) n++;
        if (!hideStatic || !hideScripts) n++;
        if (!evidence.isEmpty()) n++;
        if (!origins.isEmpty()) n++;
        if (!provenance.isEmpty()) n++;
        if (!tools.isEmpty()) n++;
        if (!roles.isEmpty()) n++;
        if (!sessions.isEmpty()) n++;
        if (!groups.isEmpty()) n++;
        if (!tags.isEmpty()) n++;
        if (!paramLocations.isEmpty() || !paramName.isBlank()) n++;
        if (bookmarkedOnly) n++;
        if (notesOnly) n++;
        if (stateChangingOnly) n++;
        if (test != TestFilter.ANY) n++;
        if (changedSinceSeq > 0) n++;
        return n;
    }

    public boolean matches(ProjectModel m, Endpoint e) {
        Annotation a = m.annotation(e.id());
        if (a.hidden() && !showHidden) return false;
        ResourceKind k = e.resourceKind();
        boolean kindsExplicit = !kinds.isEmpty();
        if (kindsExplicit) {
            if (!kinds.contains(k)) return false;
        } else {
            if (hideStatic && k.isStatic()) return false;
            if (hideScripts && k.isScriptLike()) return false;
        }
        if (!methods.isEmpty() && !methods.contains(e.method())) return false;
        if (!statuses.isEmpty() && !statusMatches(e)) return false;
        if (!evidence.isEmpty() && !evidence.contains(e.evidence())) return false;
        if (!origins.isEmpty() && !origins.contains(e.origin().key())) return false;
        if (!provenance.isEmpty() && e.provenance().stream().noneMatch(provenance::contains)) return false;
        if (!tools.isEmpty() && e.tools().stream().noneMatch(tools::contains)) return false;
        if (!roles.isEmpty() && e.roles().stream().noneMatch(roles::contains)) return false;
        if (!sessions.isEmpty() && e.sessions().stream().noneMatch(sessions::contains)) return false;
        if (stateChangingOnly && !e.stateChanging()) return false;
        if (changedSinceSeq > 0 && e.changedSeq() < changedSinceSeq) return false;
        if (bookmarkedOnly && !a.bookmarked()) return false;
        if (notesOnly && a.notes().isBlank()) return false;
        if (!tags.isEmpty() && a.tags().stream().noneMatch(tags::contains)) return false;
        if (!groups.isEmpty()) {
            boolean any = false;
            for (String gid : groups) {
                if (gid.equals("uncategorized")) {
                    any |= m.groups().stream().noneMatch(g -> g.contains(e.id()));
                } else {
                    FunctionGroup g = m.group(gid);
                    any |= g != null && g.contains(e.id());
                }
            }
            if (!any) return false;
        }
        if (!paramLocations.isEmpty() || !paramName.isBlank()) {
            String pn = paramName.toLowerCase(Locale.ROOT);
            boolean any = e.params().stream().anyMatch(p -> (paramLocations.isEmpty() || paramLocations.contains(p.location()))
                    && (pn.isBlank() || p.name().toLowerCase(Locale.ROOT).contains(pn)));
            if (!any) return false;
        }
        if (test != TestFilter.ANY && !testMatches(m, e)) return false;
        return text.isBlank() || textMatches(m, e, a);
    }

    private boolean statusMatches(Endpoint e) {
        if (statusMode == StatusMode.CURRENT) return statuses.contains(classOf(e.lastStatus()));
        for (Integer s : e.statusCounts().keySet()) {
            if (statuses.contains(classOf(s == Endpoint.NO_RESPONSE ? null : s))) return true;
        }
        return false;
    }

    public static StatusClass classOf(Integer s) {
        if (s == null || s < 100) return StatusClass.NONE;
        if (s < 300) return StatusClass.S2XX;
        if (s < 400) return StatusClass.S3XX;
        if (s < 500) return StatusClass.S4XX;
        return StatusClass.S5XX;
    }

    private boolean testMatches(ProjectModel m, Endpoint e) {
        boolean anyTest = false, inProgress = false, tested = false, finding = false, retest = false;
        for (TestResult t : m.tests()) {
            if (!t.endpointId().equals(e.id())) continue;
            if (t.status() == TestStatus.UNTESTED) continue;
            anyTest = true;
            inProgress |= t.status() == TestStatus.IN_PROGRESS;
            tested |= t.status().covered();
            finding |= t.status() == TestStatus.FINDING;
            retest |= t.status() == TestStatus.NEEDS_RETEST;
        }
        finding |= m.findings().stream().anyMatch(f -> f.open() && f.endpointIds().contains(e.id()));
        return switch (test) {
            case UNTESTED -> !anyTest;
            case IN_PROGRESS -> inProgress;
            case TESTED -> tested;
            case HAS_FINDING -> finding;
            case NEEDS_RETEST -> retest;
            default -> true;
        };
    }

    private boolean textMatches(ProjectModel m, Endpoint e, Annotation a) {
        String q = text.toLowerCase(Locale.ROOT).strip();
        for (String term : q.split("\\s+")) {
            if (term.isEmpty()) continue;
            if (!haystack(e, a).contains(term)) return false;
        }
        return true;
    }

    private static String haystack(Endpoint e, Annotation a) {
        StringBuilder sb = new StringBuilder(256);
        sb.append(e.method()).append(' ').append(e.origin().label()).append(e.displayPath()).append(' ');
        for (String ex : e.examples()) sb.append(ex).append(' ');
        e.params().forEach(p -> sb.append(p.name()).append(' '));
        if (a.label() != null) sb.append(a.label()).append(' ');
        sb.append(a.notes()).append(' ');
        a.tags().forEach(t -> sb.append('#').append(t).append(' '));
        return sb.toString().toLowerCase(Locale.ROOT);
    }

    public static Map<String, String> describe(EndpointFilter f) {
        return Map.of("preset", f.preset.label(), "criteria", String.valueOf(f.activeCount()));
    }
}
